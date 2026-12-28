//go:build windows

package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wfpRPCAuthnDefault            uint32 = 0xFFFFFFFF
	wfpSessionFlagDynamic         uint32 = 0x00000001
	wfpMatchEqual                 uint32 = 0
	wfpUint8                      uint32 = 1
	wfpByteBlobType               uint32 = 12
	wfpSecurityDescriptorType     uint32 = 14
	wfpV4AddrMaskType             uint32 = 0x100
	wfpV6AddrMaskType             uint32 = 0x101
	wfpActionBlock                uint32 = 0x00001001
	wfpActionPermit               uint32 = 0x00001002
	wfpFilterFlagClearActionRight uint32 = 0x00000008

	wfpBlockWeight  uintptr = 14
	wfpPermitWeight uintptr = 15
)

var (
	modFwpuclnt                  = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0          = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0         = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmSubLayerAdd0         = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0           = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0    = modFwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmGetAppIdFromFileName = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0          = modFwpuclnt.NewProc("FwpmFreeMemory0")

	wfpLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1,
		Data2: 0x05a7,
		Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	wfpLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b,
		Data2: 0x319f,
		Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	wfpConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87,
		Data2: 0x8644,
		Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	wfpConditionALEUserID = windows.GUID{
		Data1: 0xaf043a0a,
		Data2: 0xb34d,
		Data3: 0x4f86,
		Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66},
	}
	wfpConditionIPRemoteAddress = windows.GUID{
		Data1: 0xb235ae9a,
		Data2: 0x1d64,
		Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
)

type wfpDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type wfpSession0 struct {
	SessionKey           windows.GUID
	DisplayData          wfpDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	Sid                  *windows.SID
	Username             *uint16
	KernelMode           int32
}

type wfpByteBlob struct {
	Size uint32
	Data *uint8
}

type wfpSubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  wfpDisplayData0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData wfpByteBlob
	Weight       uint16
}

type wfpValue0 struct {
	Type  uint32
	Value uintptr
}

type wfpFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue wfpValue0
}

type wfpAction0 struct {
	Type  uint32
	Value windows.GUID
}

type wfpFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         wfpDisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        wfpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              wfpValue0
	NumFilterConditions uint32
	FilterCondition     *wfpFilterCondition0
	Action              wfpAction0
	Offset1             [4]byte
	Context             windows.GUID
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     wfpValue0
}

type wfpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

type wfpV6AddrAndMask struct {
	Addr         [16]byte
	PrefixLength uint8
}

func makeWFPDisplayData(name, desc string) wfpDisplayData0 {
	n, _ := windows.UTF16PtrFromString(name)
	d, _ := windows.UTF16PtrFromString(desc)
	return wfpDisplayData0{Name: n, Description: d}
}

// collectAppExecutables returns the target executable, its Squirrel
// app-* counterpart, and helper executables inside the dedicated app
// directory without walking unrelated executables in a shared parent folder.
func collectAppExecutables(executablePath string) []string {
	cleaned := filepath.Clean(strings.TrimSpace(executablePath))
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		cleaned = resolved
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		if len(out) >= 32 {
			return
		}
		cleanedPath := filepath.Clean(p)
		key := strings.ToLower(cleanedPath)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, cleanedPath)
	}
	addExistingFile := func(p string) {
		if len(out) >= 32 {
			return
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			add(p)
		}
	}
	addDirectoryExecutables := func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".exe") {
				continue
			}
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			addExistingFile(filepath.Join(dir, name))
		}
	}

	addExistingFile(cleaned)
	baseName := filepath.Base(cleaned)
	baseStem := strings.TrimSuffix(baseName, filepath.Ext(baseName))
	parentDir := filepath.Dir(cleaned)
	parentName := filepath.Base(parentDir)
	if strings.HasPrefix(strings.ToLower(parentName), "app-") {
		addExistingFile(filepath.Join(filepath.Dir(parentDir), baseName))
		addDirectoryExecutables(parentDir)
		sort.Strings(out)
		return out
	}

	entries, err := os.ReadDir(parentDir)
	if err == nil {
		var appDirs []string
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasPrefix(strings.ToLower(entry.Name()), "app-") {
				continue
			}
			appDir := filepath.Join(parentDir, entry.Name())
			candidate := filepath.Join(appDir, baseName)
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				appDirs = append(appDirs, appDir)
			}
		}
		sort.Strings(appDirs)
		for _, appDir := range appDirs {
			addExistingFile(filepath.Join(appDir, baseName))
			addDirectoryExecutables(appDir)
		}
	}
	if isDedicatedAppDirectory(parentDir, baseStem) {
		addDirectoryExecutables(parentDir)
	}
	sort.Strings(out)
	return out
}

func isDedicatedAppDirectory(dir, executableStem string) bool {
	stem := strings.ToLower(strings.TrimSpace(executableStem))
	if stem == "" {
		return false
	}
	if strings.ToLower(filepath.Base(dir)) == stem {
		return true
	}
	return strings.ToLower(filepath.Base(filepath.Dir(dir))) == stem
}

// wfpLoopbackFence manages a dynamic Windows Filtering Platform (WFP) session
// that blocks attached applications from reaching host loopback proxies
// (127.0.0.0/8 and ::1/128). Unmarked processes are soft-permitted at a higher
// weight, so per-executable BLOCK filters only affect processes carrying the
// managed family marker. Because FWPM_SESSION_FLAG_DYNAMIC is set, Windows
// automatically purges every filter if the daemon exits or crashes.
type wfpLoopbackFence struct {
	mu          sync.Mutex
	engine      uintptr
	subLayerKey windows.GUID
	filters     map[string][]uint64
	closed      bool
}

func newWFPLoopbackFence() (*wfpLoopbackFence, error) {
	session := wfpSession0{
		DisplayData: makeWFPDisplayData("EnvaraWinTun", "Envara transparent TUN loopback fence"),
		Flags:       wfpSessionFlagDynamic,
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&session)
	pinner.Pin(session.DisplayData.Name)
	pinner.Pin(session.DisplayData.Description)
	var engine uintptr
	r0, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(wfpRPCAuthnDefault),
		0,
		uintptr(unsafe.Pointer(&session)),
		uintptr(unsafe.Pointer(&engine)),
	)
	runtime.KeepAlive(&session)
	if r0 != 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0 failed: 0x%x (%w)", r0, syscall.Errno(r0))
	}

	subLayerKey, err := windows.GenerateGUID()
	if err != nil {
		procFwpmEngineClose0.Call(engine)
		return nil, err
	}
	subLayer := wfpSubLayer0{
		SubLayerKey: subLayerKey,
		DisplayData: makeWFPDisplayData("EnvaraWinTun", "Block host loopback proxy bypass for attached apps"),
		Weight:      math.MaxUint16,
	}
	pinner.Pin(&subLayer)
	pinner.Pin(subLayer.DisplayData.Name)
	pinner.Pin(subLayer.DisplayData.Description)
	r0, _, _ = procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(&subLayer)), 0)
	runtime.KeepAlive(&subLayer)
	if r0 != 0 {
		procFwpmEngineClose0.Call(engine)
		return nil, fmt.Errorf("FwpmSubLayerAdd0 failed: 0x%x (%w)", r0, syscall.Errno(r0))
	}

	// Soft-permit unmarked processes (S-1-5-15 not deny-only) to loopback with
	// higher weight than the per-executable BLOCK filters, so only processes
	// launched with the family marker are fenced off their loopback proxies.
	permitDescriptor, err := buildFamilyPermitDescriptor()
	if err != nil {
		procFwpmEngineClose0.Call(engine)
		return nil, err
	}
	v4Mask := wfpV4AddrAndMask{Addr: 0x7f000000, Mask: 0xff000000}
	if err := addWFPLoopbackPermitFilter(
		engine,
		subLayerKey,
		wfpLayerALEAuthConnectV4,
		permitDescriptor,
		wfpV4AddrMaskType,
		unsafe.Pointer(&v4Mask),
		"Permit IPv4 loopback for unmarked processes",
	); err != nil {
		procFwpmEngineClose0.Call(engine)
		return nil, err
	}
	var v6Addr [16]byte
	v6Addr[15] = 1
	v6Mask := wfpV6AddrAndMask{Addr: v6Addr, PrefixLength: 128}
	if err := addWFPLoopbackPermitFilter(
		engine,
		subLayerKey,
		wfpLayerALEAuthConnectV6,
		permitDescriptor,
		wfpV6AddrMaskType,
		unsafe.Pointer(&v6Mask),
		"Permit IPv6 loopback for unmarked processes",
	); err != nil {
		procFwpmEngineClose0.Call(engine)
		return nil, err
	}
	runtime.KeepAlive(&v4Mask)
	runtime.KeepAlive(&v6Mask)
	runtime.KeepAlive(permitDescriptor)

	return &wfpLoopbackFence{
		engine:      engine,
		subLayerKey: subLayerKey,
		filters:     make(map[string][]uint64),
	}, nil
}

func addWFPLoopbackPermitFilter(
	engine uintptr,
	subLayerKey windows.GUID,
	layerKey windows.GUID,
	descriptor *windows.SECURITY_DESCRIPTOR,
	addressType uint32,
	address unsafe.Pointer,
	description string,
) error {
	if engine == 0 || descriptor == nil || address == nil {
		return errors.New("invalid WFP loopback permit filter input")
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(descriptor)
	pinner.Pin(address)
	descriptorBlob := wfpByteBlob{
		Size: descriptor.Length(),
		Data: (*uint8)(unsafe.Pointer(descriptor)),
	}
	pinner.Pin(&descriptorBlob)
	displayData := makeWFPDisplayData("EnvaraWinTun", description)
	pinner.Pin(displayData.Name)
	pinner.Pin(displayData.Description)
	conditions := [2]wfpFilterCondition0{
		{
			FieldKey:       wfpConditionALEUserID,
			MatchType:      wfpMatchEqual,
			ConditionValue: wfpValue0{Type: wfpSecurityDescriptorType, Value: uintptr(unsafe.Pointer(&descriptorBlob))},
		},
		{
			FieldKey:       wfpConditionIPRemoteAddress,
			MatchType:      wfpMatchEqual,
			ConditionValue: wfpValue0{Type: addressType, Value: uintptr(address)},
		},
	}
	pinner.Pin(&conditions)
	filter := wfpFilter0{
		DisplayData:         displayData,
		Flags:               0,
		LayerKey:            layerKey,
		SubLayerKey:         subLayerKey,
		Weight:              wfpValue0{Type: wfpUint8, Value: wfpPermitWeight},
		NumFilterConditions: 2,
		FilterCondition:     &conditions[0],
		Action:              wfpAction0{Type: wfpActionPermit},
	}
	pinner.Pin(&filter)
	var filterID uint64
	pinner.Pin(&filterID)
	r0, _, _ := procFwpmFilterAdd0.Call(
		engine,
		uintptr(unsafe.Pointer(&filter)),
		0,
		uintptr(unsafe.Pointer(&filterID)),
	)
	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(&descriptorBlob)
	runtime.KeepAlive(address)
	runtime.KeepAlive(&conditions)
	runtime.KeepAlive(&filter)
	if r0 != 0 {
		return fmt.Errorf("FwpmFilterAdd0(permit %s) failed: 0x%x", description, r0)
	}
	return nil
}

func (f *wfpLoopbackFence) addLoopbackBlocksForExe(exePath string) ([]uint64, error) {
	utf16Path, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, err
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(utf16Path)
	var appID *wfpByteBlob
	pinner.Pin(&appID)
	r0, _, _ := procFwpmGetAppIdFromFileName.Call(
		uintptr(unsafe.Pointer(utf16Path)),
		uintptr(unsafe.Pointer(&appID)),
	)
	if r0 != 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%s) failed: 0x%x", exePath, r0)
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appID)))
	pinner.Pin(appID)

	var added []uint64
	rollback := func() {
		for _, id := range added {
			procFwpmFilterDeleteById0.Call(f.engine, uintptr(id))
		}
	}

	// Block IPv4 127.0.0.0/8 outbound for this executable.
	v4Mask := wfpV4AddrAndMask{Addr: 0x7f000000, Mask: 0xff000000}
	var v6Addr [16]byte
	v6Addr[15] = 1
	v6Mask := wfpV6AddrAndMask{Addr: v6Addr, PrefixLength: 128}
	pinner.Pin(&v4Mask)
	pinner.Pin(&v6Mask)

	condV4 := [2]wfpFilterCondition0{
		{
			FieldKey:       wfpConditionALEAppID,
			MatchType:      wfpMatchEqual,
			ConditionValue: wfpValue0{Type: wfpByteBlobType, Value: uintptr(unsafe.Pointer(appID))},
		},
		{
			FieldKey:       wfpConditionIPRemoteAddress,
			MatchType:      wfpMatchEqual,
			ConditionValue: wfpValue0{Type: wfpV4AddrMaskType, Value: uintptr(unsafe.Pointer(&v4Mask))},
		},
	}
	pinner.Pin(&condV4)
	displayV4 := makeWFPDisplayData("EnvaraWinTun", "Block IPv4 loopback bypass")
	pinner.Pin(displayV4.Name)
	pinner.Pin(displayV4.Description)
	filterV4 := wfpFilter0{
		DisplayData:         displayV4,
		Flags:               wfpFilterFlagClearActionRight,
		LayerKey:            wfpLayerALEAuthConnectV4,
		SubLayerKey:         f.subLayerKey,
		Weight:              wfpValue0{Type: wfpUint8, Value: wfpBlockWeight},
		NumFilterConditions: 2,
		FilterCondition:     &condV4[0],
		Action:              wfpAction0{Type: wfpActionBlock},
	}
	pinner.Pin(&filterV4)
	var idV4 uint64
	pinner.Pin(&idV4)
	r0, _, _ = procFwpmFilterAdd0.Call(f.engine, uintptr(unsafe.Pointer(&filterV4)), 0, uintptr(unsafe.Pointer(&idV4)))
	runtime.KeepAlive(&condV4)
	runtime.KeepAlive(&filterV4)
	if r0 != 0 {
		rollback()
		return nil, fmt.Errorf("FwpmFilterAdd0(v4) failed: 0x%x", r0)
	}
	added = append(added, idV4)

	// Block IPv6 ::1/128 outbound for this executable.
	condV6 := [2]wfpFilterCondition0{
		{
			FieldKey:       wfpConditionALEAppID,
			MatchType:      wfpMatchEqual,
			ConditionValue: wfpValue0{Type: wfpByteBlobType, Value: uintptr(unsafe.Pointer(appID))},
		},
		{
			FieldKey:       wfpConditionIPRemoteAddress,
			MatchType:      wfpMatchEqual,
			ConditionValue: wfpValue0{Type: wfpV6AddrMaskType, Value: uintptr(unsafe.Pointer(&v6Mask))},
		},
	}
	pinner.Pin(&condV6)
	displayV6 := makeWFPDisplayData("EnvaraWinTun", "Block IPv6 loopback bypass")
	pinner.Pin(displayV6.Name)
	pinner.Pin(displayV6.Description)
	filterV6 := wfpFilter0{
		DisplayData:         displayV6,
		Flags:               wfpFilterFlagClearActionRight,
		LayerKey:            wfpLayerALEAuthConnectV6,
		SubLayerKey:         f.subLayerKey,
		Weight:              wfpValue0{Type: wfpUint8, Value: wfpBlockWeight},
		NumFilterConditions: 2,
		FilterCondition:     &condV6[0],
		Action:              wfpAction0{Type: wfpActionBlock},
	}
	pinner.Pin(&filterV6)
	var idV6 uint64
	pinner.Pin(&idV6)
	r0, _, _ = procFwpmFilterAdd0.Call(f.engine, uintptr(unsafe.Pointer(&filterV6)), 0, uintptr(unsafe.Pointer(&idV6)))
	runtime.KeepAlive(&condV6)
	runtime.KeepAlive(&filterV6)
	if r0 != 0 {
		rollback()
		return nil, fmt.Errorf("FwpmFilterAdd0(v6) failed: 0x%x", r0)
	}
	added = append(added, idV6)
	return added, nil
}

func (f *wfpLoopbackFence) blockLoopbackForSession(sessionID, executablePath string) error {
	if f == nil {
		return errors.New("wfp loopback fence unavailable")
	}
	exes := collectAppExecutables(executablePath)
	if len(exes) == 0 {
		return errors.New("no valid executable path for WFP loopback fence")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.engine == 0 {
		return errors.New("wfp loopback fence closed")
	}
	var all []uint64
	for _, exe := range exes {
		ids, err := f.addLoopbackBlocksForExe(exe)
		if err != nil {
			for _, id := range all {
				procFwpmFilterDeleteById0.Call(f.engine, uintptr(id))
			}
			return err
		}
		all = append(all, ids...)
	}
	f.filters[sessionID] = append(f.filters[sessionID], all...)
	return nil
}

func (f *wfpLoopbackFence) unblockSession(sessionID string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	ids := f.filters[sessionID]
	delete(f.filters, sessionID)
	engine := f.engine
	closed := f.closed
	f.mu.Unlock()
	if closed || engine == 0 {
		return
	}
	for _, id := range ids {
		procFwpmFilterDeleteById0.Call(engine, uintptr(id))
	}
}

func (f *wfpLoopbackFence) removeSession(sessionID string) {
	f.unblockSession(sessionID)
}

func (f *wfpLoopbackFence) close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	engine := f.engine
	f.engine = 0
	var all []uint64
	for id, ids := range f.filters {
		all = append(all, ids...)
		delete(f.filters, id)
	}
	f.mu.Unlock()
	if engine != 0 {
		for _, id := range all {
			procFwpmFilterDeleteById0.Call(engine, uintptr(id))
		}
		procFwpmEngineClose0.Call(engine)
	}
}
