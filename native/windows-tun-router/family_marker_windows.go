//go:build windows

package main

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	familyMarkerSIDString = "S-1-5-15"
	familyUsersSIDString  = "S-1-5-32-545"
	familyPermitSDDL      = "O:SYG:SYD:(A;;CC;;;" + familyMarkerSIDString + ")"
)

var (
	modAdvapi32               = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken = modAdvapi32.NewProc("CreateRestrictedToken")
)

func lookupFamilySID(value string) (*windows.SID, error) {
	sid, err := windows.StringToSid(value)
	if err != nil {
		return nil, fmt.Errorf("parse SID %s: %w", value, err)
	}
	if sid == nil || !sid.IsValid() || sid.String() != value {
		return nil, fmt.Errorf("invalid SID %s", value)
	}
	return sid, nil
}

// tokenMarkerSIDDenyOnly reports whether markerSID is present in the token
// exactly as a deny-only group (SE_GROUP_USE_FOR_DENY_ONLY set, not enabled).
func tokenMarkerSIDDenyOnly(token windows.Token, markerSID *windows.SID) (bool, error) {
	if token == 0 || markerSID == nil {
		return false, errors.New("invalid token or marker SID")
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false, err
	}
	found := false
	for _, group := range groups.AllGroups() {
		if group.Sid == nil || !group.Sid.Equals(markerSID) {
			continue
		}
		found = true
		if group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 || group.Attributes&windows.SE_GROUP_ENABLED != 0 {
			return false, nil
		}
	}
	return found, nil
}

// createFamilyMarkedToken derives a restricted copy of the caller's primary
// token with S-1-5-15 (This Organization) set to deny-only. Children and
// grandchildren inherit the deny-only group. CreateRestrictedToken must run
// against the process's own token handle rather than a DuplicateTokenEx copy;
// otherwise CreateProcessAsUser fails with ERROR_PRIVILEGE_NOT_HELD (1314)
// when the caller lacks SeAssignPrimaryTokenPrivilege.
func createFamilyMarkedToken() (windows.Token, error) {
	markerSID, err := lookupFamilySID(familyMarkerSIDString)
	if err != nil {
		return 0, err
	}

	var base windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ADJUST_SESSIONID|windows.TOKEN_QUERY,
		&base,
	); err != nil {
		return 0, fmt.Errorf("open current process token: %w", err)
	}
	defer base.Close()

	sidAndAttributes := windows.SIDAndAttributes{Sid: markerSID, Attributes: 0}
	var restricted windows.Token
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(markerSID)
	pinner.Pin(&sidAndAttributes)
	pinner.Pin(&restricted)
	r0, _, callErr := procCreateRestrictedToken.Call(
		uintptr(base),
		0,
		1,
		uintptr(unsafe.Pointer(&sidAndAttributes)),
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	runtime.KeepAlive(markerSID)
	runtime.KeepAlive(&sidAndAttributes)
	runtime.KeepAlive(base)
	if r0 == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return 0, fmt.Errorf("CreateRestrictedToken failed: %w", callErr)
		}
		return 0, errors.New("CreateRestrictedToken failed")
	}
	if restricted == 0 {
		return 0, errors.New("CreateRestrictedToken returned an empty token")
	}

	denyOnly, err := tokenMarkerSIDDenyOnly(restricted, markerSID)
	if err != nil {
		_ = restricted.Close()
		return 0, fmt.Errorf("verify family marker token: %w", err)
	}
	if !denyOnly {
		_ = restricted.Close()
		return 0, errors.New("S-1-5-15 is not deny-only in the derived token")
	}
	return restricted, nil
}

// tokenIsFamilyMarked reports whether the token carries the exact family
// marker feature: S-1-5-15 exists and is deny-only, while BUILTIN\Users
// (S-1-5-32-545) still exists as an enabled, non-deny-only group. The Users
// check avoids classifying all-deny-only sandbox tokens (such as Chromium
// renderer tokens) as managed-family processes.
func tokenIsFamilyMarked(token windows.Token) (bool, error) {
	if token == 0 {
		return false, errors.New("missing token")
	}
	markerSID, err := lookupFamilySID(familyMarkerSIDString)
	if err != nil {
		return false, err
	}
	usersSID, err := lookupFamilySID(familyUsersSIDString)
	if err != nil {
		return false, err
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false, err
	}
	markerDenyOnly := false
	markerInvalid := false
	usersEnabled := false
	usersInvalid := false
	for _, group := range groups.AllGroups() {
		if group.Sid == nil {
			continue
		}
		if group.Sid.Equals(markerSID) {
			if group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 && group.Attributes&windows.SE_GROUP_ENABLED == 0 {
				markerDenyOnly = true
			} else {
				markerInvalid = true
			}
			continue
		}
		if group.Sid.Equals(usersSID) {
			if group.Attributes&windows.SE_GROUP_ENABLED != 0 && group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
				usersEnabled = true
			} else {
				usersInvalid = true
			}
		}
	}
	return markerDenyOnly && !markerInvalid && usersEnabled && !usersInvalid, nil
}

func processIsFamilyMarked(pid uint32) (bool, error) {
	if pid == 0 {
		return false, errors.New("invalid pid")
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return false, fmt.Errorf("open process %d token: %w", pid, err)
	}
	defer token.Close()
	return tokenIsFamilyMarked(token)
}

func buildFamilyPermitDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	descriptor, err := windows.SecurityDescriptorFromString(familyPermitSDDL)
	if err != nil {
		return nil, fmt.Errorf("build family permit descriptor: %w", err)
	}
	if descriptor == nil || !descriptor.IsValid() {
		return nil, errors.New("invalid family permit security descriptor")
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return nil, fmt.Errorf("read family permit security descriptor control: %w", err)
	}
	if control&windows.SE_SELF_RELATIVE == 0 {
		return nil, errors.New("family permit security descriptor is not self-relative")
	}
	return descriptor, nil
}
