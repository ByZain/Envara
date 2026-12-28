//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	familyMarkerHelperModeEnv = "ENVARA_FAMILY_MARKER_TEST_MODE"
	familyMarkerPIDFileEnv    = "ENVARA_FAMILY_MARKER_TEST_PID_FILE"
)

func requireUnrestrictedFamilyMarkToken(t *testing.T) {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatalf("OpenProcessToken(current): %v", err)
	}
	defer token.Close()
	restricted, err := token.IsRestricted()
	if err != nil {
		t.Fatalf("Token.IsRestricted: %v", err)
	}
	if restricted {
		t.Skip("current process token is restricted (sandbox); CreateRestrictedToken cannot derive the family-marked token")
	}
}

func familyTestEnvironMap(extra map[string]string) map[string]string {
	env := make(map[string]string)
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i > 0 {
			env[kv[:i]] = kv[i+1:]
		}
	}
	for key, value := range extra {
		env[key] = value
	}
	return env
}

func familyTestEnviron(extra map[string]string) []string {
	env := familyTestEnvironMap(extra)
	out := make([]string, 0, len(env))
	for key, value := range env {
		out = append(out, key+"="+value)
	}
	return out
}

func familyTestEnvironment(extra map[string]string) []uint16 {
	return buildEnvironmentBlock(familyTestEnvironMap(extra))
}

type familyMarkedTestProcess struct {
	pid          uint32
	creationTime uint64
	job          windows.Handle
	process      windows.Handle
	thread       windows.Handle
}

func spawnFamilyMarkedTestProcess(t *testing.T, token windows.Token, args []string, extraEnv map[string]string) *familyMarkedTestProcess {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	applicationName, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(executable): %v", err)
	}
	commandLine, err := windows.UTF16PtrFromString(buildCommandLine(executable, args))
	if err != nil {
		t.Fatalf("UTF16PtrFromString(commandLine): %v", err)
	}
	envBlock := familyTestEnvironment(extraEnv)
	var environment *uint16
	if len(envBlock) > 0 {
		environment = &envBlock[0]
	}
	var startup windows.StartupInfo
	startup.Cb = uint32(unsafe.Sizeof(startup))
	var processInfo windows.ProcessInformation
	if err := windows.CreateProcessAsUser(
		token,
		applicationName,
		commandLine,
		nil,
		nil,
		false,
		windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT,
		environment,
		nil,
		&startup,
		&processInfo,
	); err != nil {
		t.Fatalf("CreateProcessAsUser: %v", err)
	}
	runtime.KeepAlive(applicationName)
	runtime.KeepAlive(commandLine)
	runtime.KeepAlive(envBlock)

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(processInfo.Process, &creation, &exit, &kernel, &user); err != nil {
		_ = windows.TerminateProcess(processInfo.Process, 1)
		_ = windows.CloseHandle(processInfo.Thread)
		_ = windows.CloseHandle(processInfo.Process)
		t.Fatalf("GetProcessTimes: %v", err)
	}
	job, err := createSessionJob()
	if err != nil {
		_ = windows.TerminateProcess(processInfo.Process, 1)
		_ = windows.CloseHandle(processInfo.Thread)
		_ = windows.CloseHandle(processInfo.Process)
		t.Fatalf("createSessionJob: %v", err)
	}
	if err := windows.AssignProcessToJobObject(job, processInfo.Process); err != nil {
		_ = windows.TerminateProcess(processInfo.Process, 1)
		_ = windows.CloseHandle(job)
		_ = windows.CloseHandle(processInfo.Thread)
		_ = windows.CloseHandle(processInfo.Process)
		t.Fatalf("AssignProcessToJobObject: %v", err)
	}
	if _, err := windows.ResumeThread(processInfo.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		_ = windows.CloseHandle(processInfo.Thread)
		_ = windows.CloseHandle(processInfo.Process)
		t.Fatalf("ResumeThread: %v", err)
	}
	return &familyMarkedTestProcess{
		pid:          processInfo.ProcessId,
		creationTime: uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime),
		job:          job,
		process:      processInfo.Process,
		thread:       processInfo.Thread,
	}
}

func (p *familyMarkedTestProcess) cleanup() {
	if p == nil {
		return
	}
	if p.job != 0 {
		_ = windows.TerminateJobObject(p.job, 1)
	}
	_, _ = windows.WaitForSingleObject(p.process, 2000)
	if p.job != 0 {
		_ = windows.CloseHandle(p.job)
	}
	if p.thread != 0 {
		_ = windows.CloseHandle(p.thread)
	}
	if p.process != 0 {
		_ = windows.CloseHandle(p.process)
	}
}

func waitForPIDFile(t *testing.T, path string, timeout time.Duration) uint32 {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			text := strings.TrimSpace(string(data))
			if text != "" {
				value, parseErr := strconv.ParseUint(text, 10, 32)
				if parseErr == nil && value != 0 {
					return uint32(value)
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for PID file %s", path)
	return 0
}

func waitForFamilyMarkedPID(t *testing.T, pid uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		marked, err := processIsFamilyMarked(pid)
		if err == nil && marked {
			return
		}
		lastErr = err
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("process %d was not recognized as family-marked (last error: %v)", pid, lastErr)
}

// TestFamilyMarkerHelperProcess is a helper entry point launched with either
// the unmarked or family-marked token by the tests below.
func TestFamilyMarkerHelperProcess(t *testing.T) {
	mode := os.Getenv(familyMarkerHelperModeEnv)
	if mode == "" {
		t.Skip("helper process; launched only by family marker tests")
	}
	switch mode {
	case "child":
		cmd := exec.Command(os.Args[0], "-test.run=^TestFamilyMarkerHelperProcess$")
		cmd.Env = familyTestEnviron(map[string]string{familyMarkerHelperModeEnv: "grandchild"})
		if err := cmd.Start(); err != nil {
			t.Fatalf("start grandchild: %v", err)
		}
		if pidFile := os.Getenv(familyMarkerPIDFileEnv); pidFile != "" {
			if err := os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
				t.Fatalf("write grandchild pid file: %v", err)
			}
		}
		time.Sleep(30 * time.Second)
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	case "grandchild", "sleep":
		time.Sleep(30 * time.Second)
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}

func TestUnmarkedProcessNotBlockedEvenWithMatchingSessionExecutable(t *testing.T) {
	if os.Getenv(familyMarkerHelperModeEnv) != "" {
		t.Skip("helper process")
	}
	pid := uint32(os.Getpid())
	marked, err := processIsFamilyMarked(pid)
	if err != nil {
		t.Fatalf("processIsFamilyMarked(self): %v", err)
	}
	if marked {
		t.Skip("current test process already carries the family marker")
	}
	executablePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	handler := newJobSplitHandler(nil, nil)
	defer handler.close()
	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob: %v", err)
	}
	route := socksRoute{Host: "127.0.0.1", Port: 10808, Username: "envara", Password: "secret"}
	const sessionID = "sess-unmanaged_1"
	if err := handler.addSession(sessionID, job, route); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("addSession: %v", err)
	}
	defer handler.stopSession(sessionID)

	// Sessions no longer retain executable paths; an unmarked process is never
	// blocked by session registration, even when it runs the same executable.
	if handler.isBlockedUnmanagedPID("tcp", pid) {
		t.Fatalf("unmarked current process %q (pid=%d) must not be blocked by a matching session executable", executablePath, pid)
	}
}

func TestMarkedChildProcessIsDetectedAndBlocked(t *testing.T) {
	if os.Getenv(familyMarkerHelperModeEnv) != "" {
		t.Skip("helper process")
	}
	requireUnrestrictedFamilyMarkToken(t)
	markedToken, err := createFamilyMarkedToken()
	if err != nil {
		t.Fatalf("createFamilyMarkedToken: %v", err)
	}
	defer markedToken.Close()

	handler := newJobSplitHandler(nil, nil)
	defer handler.close()
	child := spawnFamilyMarkedTestProcess(
		t,
		markedToken,
		[]string{"-test.run=^TestFamilyMarkerHelperProcess$"},
		map[string]string{familyMarkerHelperModeEnv: "sleep"},
	)
	defer child.cleanup()
	if child.pid == 0 || child.pid == uint32(os.Getpid()) {
		t.Fatalf("unexpected child pid %d", child.pid)
	}
	waitForFamilyMarkedPID(t, child.pid)
	if !handler.isBlockedUnmanagedPID("tcp", child.pid) {
		t.Fatalf("marked child pid %d outside any managed job must be blocked", child.pid)
	}
}

func TestMarkedGrandchildInheritsFamilyMarker(t *testing.T) {
	if os.Getenv(familyMarkerHelperModeEnv) != "" {
		t.Skip("helper process")
	}
	requireUnrestrictedFamilyMarkToken(t)
	markedToken, err := createFamilyMarkedToken()
	if err != nil {
		t.Fatalf("createFamilyMarkedToken: %v", err)
	}
	defer markedToken.Close()

	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	child := spawnFamilyMarkedTestProcess(
		t,
		markedToken,
		[]string{"-test.run=^TestFamilyMarkerHelperProcess$"},
		map[string]string{
			familyMarkerHelperModeEnv: "child",
			familyMarkerPIDFileEnv:    pidFile,
		},
	)
	defer child.cleanup()
	grandchildPID := waitForPIDFile(t, pidFile, 10*time.Second)
	if grandchildPID == 0 || grandchildPID == child.pid || grandchildPID == uint32(os.Getpid()) {
		t.Fatalf("unexpected grandchild pid %d (child=%d self=%d)", grandchildPID, child.pid, os.Getpid())
	}
	waitForFamilyMarkedPID(t, grandchildPID)

	handler := newJobSplitHandler(nil, nil)
	defer handler.close()
	if !handler.isBlockedUnmanagedPID("tcp", grandchildPID) {
		t.Fatalf("marked grandchild pid %d outside any managed job must be blocked", grandchildPID)
	}
}

func TestAttachSessionRejectsUnmarkedProcessWithoutTun(t *testing.T) {
	if os.Getenv(familyMarkerHelperModeEnv) != "" {
		t.Skip("helper process")
	}
	route := socksRoute{Host: "127.0.0.1", Port: 10808, Username: "envara", Password: "secret"}
	cases := []struct {
		name  string
		check func(uint32) (bool, error)
	}{
		{
			name:  "unmarked",
			check: func(uint32) (bool, error) { return false, nil },
		},
		{
			name:  "unreadable",
			check: func(uint32) (bool, error) { return false, errors.New("access denied") },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := newJobSplitHandler(nil, nil)
			defer handler.close()
			proc := spawnAttachPIDTestProcess(t)
			defer proc.cleanup()

			tunDev := &lifecycleMockTun{name: "EnvaraWinTun"}
			stack := &lifecycleMockStack{}
			state := &daemonState{
				ctx:            context.Background(),
				handler:        handler,
				tun:            tunDev,
				stack:          stack,
				tunName:        "EnvaraWinTun",
				isFamilyMarked: tc.check,
			}
			const sessionID = "sess-unmarked-attach"
			code, err := state.attachSession(sessionID, proc.pid, proc.creationTime, `C:\Windows\System32\cmd.exe`, route)
			if code != "FAMILY_MARK_MISSING" || err == nil {
				t.Fatalf("expected FAMILY_MARK_MISSING error, got code=%q err=%v", code, err)
			}
			if handler.hasSession(sessionID) {
				t.Fatal("rejected unmarked session must not be registered")
			}
			if handler.activeSessionCount() != 0 {
				t.Fatalf("expected no active sessions, got %d", handler.activeSessionCount())
			}
			proc.waitExited(t)
			if !tunDev.closed || !stack.closed {
				t.Fatalf("expected failed attach to close idle TUN (tun=%v stack=%v)", tunDev.closed, stack.closed)
			}
		})
	}
}

func createAllGroupsDenyOnlyTestToken(t *testing.T) windows.Token {
	t.Helper()
	var base windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ADJUST_SESSIONID|windows.TOKEN_QUERY,
		&base,
	); err != nil {
		t.Fatalf("open current token: %v", err)
	}
	defer base.Close()
	groups, err := base.GetTokenGroups()
	if err != nil {
		t.Fatalf("GetTokenGroups: %v", err)
	}
	seen := make(map[string]struct{})
	var disable []windows.SIDAndAttributes
	for _, group := range groups.AllGroups() {
		if group.Sid == nil || group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
			continue
		}
		// Logon and integrity SIDs are not ordinary group memberships; Chromium
		// and similar sandboxes leave them alone while making all other groups
		// deny-only.
		if group.Attributes&(windows.SE_GROUP_LOGON_ID|windows.SE_GROUP_INTEGRITY) != 0 {
			continue
		}
		key := group.Sid.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		disable = append(disable, windows.SIDAndAttributes{Sid: group.Sid, Attributes: 0})
	}
	if len(disable) == 0 {
		t.Fatal("no enabled groups available to disable")
	}
	var restricted windows.Token
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&base)
	pinner.Pin(groups)
	pinner.Pin(&disable[0])
	pinner.Pin(&restricted)
	r0, _, callErr := procCreateRestrictedToken.Call(
		uintptr(base),
		0,
		uintptr(len(disable)),
		uintptr(unsafe.Pointer(&disable[0])),
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	runtime.KeepAlive(groups)
	runtime.KeepAlive(disable)
	if r0 == 0 {
		t.Fatalf("CreateRestrictedToken(all groups): %v", callErr)
	}
	if restricted == 0 {
		t.Fatal("CreateRestrictedToken returned an empty token")
	}
	return restricted
}

func TestFamilyMarkerFeatureDistinguishesAllDenyOnlyToken(t *testing.T) {
	if os.Getenv(familyMarkerHelperModeEnv) != "" {
		t.Skip("helper process")
	}
	requireUnrestrictedFamilyMarkToken(t)
	markerSID, err := lookupFamilySID(familyMarkerSIDString)
	if err != nil {
		t.Fatalf("lookupFamilySID(marker): %v", err)
	}
	usersSID, err := lookupFamilySID(familyUsersSIDString)
	if err != nil {
		t.Fatalf("lookupFamilySID(users): %v", err)
	}

	var current windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &current); err != nil {
		t.Fatalf("OpenProcessToken(current): %v", err)
	}
	defer current.Close()
	marked, err := tokenIsFamilyMarked(current)
	if err != nil {
		t.Fatalf("tokenIsFamilyMarked(current): %v", err)
	}
	if marked {
		t.Skip("current test process already carries the family marker")
	}

	markedToken, err := createFamilyMarkedToken()
	if err != nil {
		t.Fatalf("createFamilyMarkedToken: %v", err)
	}
	defer markedToken.Close()
	marked, err = tokenIsFamilyMarked(markedToken)
	if err != nil {
		t.Fatalf("tokenIsFamilyMarked(marked): %v", err)
	}
	if !marked {
		t.Fatal("derived family-marked token must satisfy tokenIsFamilyMarked")
	}

	allDenyOnly := createAllGroupsDenyOnlyTestToken(t)
	defer allDenyOnly.Close()
	groups, err := allDenyOnly.GetTokenGroups()
	if err != nil {
		t.Fatalf("GetTokenGroups(all deny only): %v", err)
	}
	markerDenyOnly := false
	usersDenyOnly := false
	ordinaryGroupsAllDenyOnly := true
	for _, group := range groups.AllGroups() {
		if group.Sid == nil {
			continue
		}
		if group.Attributes&(windows.SE_GROUP_LOGON_ID|windows.SE_GROUP_INTEGRITY) == 0 {
			if group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 || group.Attributes&windows.SE_GROUP_ENABLED != 0 {
				ordinaryGroupsAllDenyOnly = false
			}
		}
		if group.Sid.Equals(markerSID) {
			markerDenyOnly = group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 && group.Attributes&windows.SE_GROUP_ENABLED == 0
		}
		if group.Sid.Equals(usersSID) {
			usersDenyOnly = group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 && group.Attributes&windows.SE_GROUP_ENABLED == 0
		}
	}
	if !markerDenyOnly || !usersDenyOnly || !ordinaryGroupsAllDenyOnly {
		t.Fatalf("fixture precondition failed: markerDenyOnly=%v usersDenyOnly=%v ordinaryGroupsAllDenyOnly=%v", markerDenyOnly, usersDenyOnly, ordinaryGroupsAllDenyOnly)
	}
	marked, err = tokenIsFamilyMarked(allDenyOnly)
	if err != nil {
		t.Fatalf("tokenIsFamilyMarked(all deny only): %v", err)
	}
	if marked {
		t.Fatal("all-groups-deny-only sandbox token must not be classified as family-marked")
	}
}

func TestBuildFamilyPermitDescriptorIsSelfRelative(t *testing.T) {
	descriptor, err := buildFamilyPermitDescriptor()
	if err != nil {
		t.Fatalf("buildFamilyPermitDescriptor: %v", err)
	}
	if !descriptor.IsValid() {
		t.Fatal("family permit descriptor is not valid")
	}
	control, _, err := descriptor.Control()
	if err != nil {
		t.Fatalf("descriptor.Control: %v", err)
	}
	if control&windows.SE_SELF_RELATIVE == 0 {
		t.Fatalf("family permit descriptor is not self-relative: control=0x%x", control)
	}
	if got := descriptor.String(); got != familyPermitSDDL {
		t.Fatalf("family permit descriptor SDDL = %q, want %q", got, familyPermitSDDL)
	}
}
