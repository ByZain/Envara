//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

type spawnRequest struct {
	ExecutablePath string            `json:"executablePath"`
	Args           []string          `json:"args"`
	Cwd            string            `json:"cwd"`
	Env            map[string]string `json:"env"`
	PrivacyHookDLL string            `json:"privacyHookDll,omitempty"`
}

type spawnControl struct {
	Op string `json:"op"`
}

type spawnSpawnedMessage struct {
	Type         string     `json:"type"`
	PID          uint32     `json:"pid"`
	CreationTime flexUint64 `json:"creationTime"`
}

type spawnResumedMessage struct {
	Type         string `json:"type"`
	OK           bool   `json:"ok"`
	Code         string `json:"code,omitempty"`
	Message      string `json:"message,omitempty"`
	HookInjected bool   `json:"hookInjected"`
	HookError    string `json:"hookError,omitempty"`
}

type spawnExitedMessage struct {
	Type     string `json:"type"`
	ExitCode uint32 `json:"exitCode"`
}

type spawnErrorMessage struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func emitSpawnError(code, message string) {
	emitJSON(spawnErrorMessage{Type: "error", Code: code, Message: message})
	fmt.Fprintln(os.Stderr, code+": "+message)
}

func validateSpawnRequest(req *spawnRequest) error {
	if req.ExecutablePath == "" || len(req.ExecutablePath) > 4096 {
		return errors.New("executablePath is required")
	}
	if strings.ContainsAny(req.ExecutablePath, "\x00\r\n\"") {
		return errors.New("executablePath contains illegal characters")
	}
	if !strings.Contains(req.ExecutablePath, `\`) && !strings.Contains(req.ExecutablePath, "/") {
		return errors.New("executablePath must be an absolute path")
	}
	if req.PrivacyHookDLL != "" {
		if len(req.PrivacyHookDLL) > 4096 {
			return errors.New("privacyHookDll is too long")
		}
		if strings.ContainsAny(req.PrivacyHookDLL, "\x00\r\n\"") {
			return errors.New("privacyHookDll contains illegal characters")
		}
		if !filepath.IsAbs(req.PrivacyHookDLL) {
			return errors.New("privacyHookDll must be an absolute path")
		}
		if !strings.EqualFold(filepath.Ext(req.PrivacyHookDLL), ".dll") {
			return errors.New("privacyHookDll must be a .dll file")
		}
	}
	if len(req.Args) > 4096 {
		return errors.New("too many arguments")
	}
	total := len(req.ExecutablePath)
	for _, arg := range req.Args {
		if strings.ContainsRune(arg, 0) {
			return errors.New("argument contains NUL")
		}
		total += len(arg) + 1
	}
	if total > 1024*1024 {
		return errors.New("command line is too long")
	}
	if req.Cwd != "" && (len(req.Cwd) > 4096 || strings.ContainsAny(req.Cwd, "\x00\r\n\"")) {
		return errors.New("invalid cwd")
	}
	if len(req.Env) > 8192 {
		return errors.New("environment is too large")
	}
	envTotal := 0
	for key, value := range req.Env {
		if key == "" || strings.ContainsAny(key, "=\x00") {
			return errors.New("invalid environment variable name")
		}
		if strings.ContainsRune(value, 0) {
			return errors.New("environment variable value contains NUL")
		}
		envTotal += len(key) + len(value) + 2
		if envTotal > 1024*1024 {
			return errors.New("environment block is too large")
		}
	}
	return nil
}

func readProtocolLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		if err == io.EOF && strings.TrimSpace(line) != "" {
			return strings.TrimSpace(line), nil
		}
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// quoteWindowsArgument escapes an argument using the Microsoft C runtime
// command-line parsing rules (backslashes are literal unless they precede a
// quote, where they are doubled).
func quoteWindowsArgument(arg string, force bool) string {
	if arg == "" {
		return `""`
	}
	needsQuote := force
	if !needsQuote {
		for _, r := range arg {
			if r == ' ' || r == '\t' || r == '\n' || r == '\v' || r == '"' {
				needsQuote = true
				break
			}
		}
	}
	if !needsQuote {
		return arg
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for _, r := range arg {
		switch r {
		case '\\':
			backslashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, backslashes*2+1))
			b.WriteByte('"')
			backslashes = 0
		default:
			if backslashes > 0 {
				b.WriteString(strings.Repeat(`\`, backslashes))
				backslashes = 0
			}
			b.WriteRune(r)
		}
	}
	if backslashes > 0 {
		b.WriteString(strings.Repeat(`\`, backslashes*2))
	}
	b.WriteByte('"')
	return b.String()
}

func buildCommandLine(executablePath string, args []string) string {
	var b strings.Builder
	b.WriteString(quoteWindowsArgument(executablePath, true))
	for _, arg := range args {
		b.WriteByte(' ')
		b.WriteString(quoteWindowsArgument(arg, false))
	}
	return b.String()
}

func buildEnvironmentBlock(env map[string]string) []uint16 {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for key := range env {
		if key == "" || strings.ContainsAny(key, "=\x00") {
			continue
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Slice(keys, func(i, j int) bool {
		return strings.ToUpper(keys[i]) < strings.ToUpper(keys[j])
	})
	block := make([]uint16, 0, len(keys)*16)
	for _, key := range keys {
		entry := key + "=" + env[key]
		block = append(block, utf16.Encode([]rune(entry))...)
		block = append(block, 0)
	}
	block = append(block, 0)
	return block
}

var (
	procVirtualAllocEx = modKernel32.NewProc("VirtualAllocEx")
	procVirtualFreeEx  = modKernel32.NewProc("VirtualFreeEx")
	procLoadLibraryW   = modKernel32.NewProc("LoadLibraryW")
	procQueueUserAPC   = modKernel32.NewProc("QueueUserAPC")

	modPSAPI                 = windows.NewLazySystemDLL("psapi.dll")
	procEnumProcessModules   = modPSAPI.NewProc("EnumProcessModules")
	procGetModuleFileNameExW = modPSAPI.NewProc("GetModuleFileNameExW")
)

const (
	privacyHookCodeInjectionFailed = "PRIVACY_HOOK_INJECTION_FAILED"
	privacyHookCodeLoadTimeout     = "PRIVACY_HOOK_LOAD_TIMEOUT"
	privacyHookCodeLoadFailed      = "PRIVACY_HOOK_LOAD_FAILED"

	privacyHookTerminateWaitMs = 2000
)

var (
	privacyHookLoadTimeout      = 5 * time.Second
	privacyHookFastPollWindow   = 200 * time.Millisecond
	privacyHookFastPollInterval = 2 * time.Millisecond
	privacyHookPollInterval     = 25 * time.Millisecond

	errPrivacyHookLoadTimeout   = errors.New("privacy hook DLL was not loaded before timeout")
	errPrivacyHookProcessExited = errors.New("process exited before privacy hook DLL was loaded")
)

// terminateOwnedProcess ends a process created by this spawn helper. Callers
// must only pass the process handle returned by CreateProcess here.
func terminateOwnedProcess(process windows.Handle) {
	if process == 0 {
		return
	}
	_ = windows.TerminateProcess(process, 1)
	_, _ = windows.WaitForSingleObject(process, privacyHookTerminateWaitMs)
}

func normalizeComparableModulePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = strings.ReplaceAll(value, "/", `\`)
	lower := strings.ToLower(value)
	switch {
	case strings.HasPrefix(lower, `\\?\unc\`):
		value = `\\` + value[len(`\\?\unc\`):]
	case strings.HasPrefix(lower, `\\?\`):
		value = value[len(`\\?\`):]
	case strings.HasPrefix(value, `\??\`):
		value = value[len(`\??\`):]
	}
	return strings.ToLower(filepath.Clean(value))
}

func canonicalModulePath(value string) string {
	normalized := normalizeComparableModulePath(value)
	if normalized == "" {
		return ""
	}
	trimmed := strings.TrimSpace(value)
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, `\\?\unc\`):
		trimmed = `\\` + trimmed[len(`\\?\unc\`):]
	case strings.HasPrefix(lower, `\\?\`):
		trimmed = trimmed[len(`\\?\`):]
	case strings.HasPrefix(trimmed, `\??\`):
		trimmed = trimmed[len(`\??\`):]
	}
	ptr, err := windows.UTF16PtrFromString(trimmed)
	if err != nil {
		return normalized
	}
	buf := make([]uint16, 512)
	for len(buf) <= 32768 {
		length, longErr := windows.GetLongPathName(ptr, &buf[0], uint32(len(buf)))
		if longErr != nil || length == 0 {
			return normalized
		}
		if int(length) < len(buf) {
			return normalizeComparableModulePath(windows.UTF16ToString(buf[:length]))
		}
		buf = make([]uint16, len(buf)*2)
	}
	return normalized
}

func processModulePath(process windows.Handle, module windows.Handle) (string, error) {
	if err := procGetModuleFileNameExW.Find(); err != nil {
		return "", fmt.Errorf("resolve GetModuleFileNameExW: %w", err)
	}
	size := 512
	for size <= 32768 {
		buf := make([]uint16, size)
		copied, _, callErr := procGetModuleFileNameExW.Call(
			uintptr(process),
			uintptr(module),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(size),
		)
		if copied == 0 {
			return "", fmt.Errorf("GetModuleFileNameExW failed: %w", callErr)
		}
		if int(copied) < size-1 {
			return windows.UTF16ToString(buf[:copied]), nil
		}
		size *= 2
	}
	return "", errors.New("module path exceeds supported length")
}

func processModulePaths(process windows.Handle) ([]string, error) {
	if err := procEnumProcessModules.Find(); err != nil {
		return nil, fmt.Errorf("resolve EnumProcessModules: %w", err)
	}
	var needed uint32
	count := 256
	handleSize := unsafe.Sizeof(windows.Handle(0))
	for attempt := 0; attempt < 8; attempt++ {
		modules := make([]windows.Handle, count)
		ok, _, callErr := procEnumProcessModules.Call(
			uintptr(process),
			uintptr(unsafe.Pointer(&modules[0])),
			uintptr(len(modules))*handleSize,
			uintptr(unsafe.Pointer(&needed)),
		)
		if ok == 0 {
			return nil, fmt.Errorf("EnumProcessModules failed: %w", callErr)
		}
		required := int(uint64(needed) / uint64(handleSize))
		if required > len(modules) {
			count = required
			continue
		}
		paths := make([]string, 0, required)
		for i := 0; i < required; i++ {
			modulePath, err := processModulePath(process, modules[i])
			if err != nil || modulePath == "" {
				continue
			}
			paths = append(paths, modulePath)
		}
		return paths, nil
	}
	return nil, errors.New("EnumProcessModules did not stabilize")
}

func processHasLoadedPrivacyHookDLL(process windows.Handle, dllPath string) (bool, error) {
	target := normalizeComparableModulePath(dllPath)
	if target == "" {
		return false, errors.New("privacy hook dll path is empty")
	}
	paths, err := processModulePaths(process)
	if err != nil {
		return false, err
	}
	for _, modulePath := range paths {
		if normalizeComparableModulePath(modulePath) == target {
			return true, nil
		}
	}
	// MSIX / long-path launches can report a different long/short or prefixed
	// spelling of the same module; compare canonicalized paths as a fallback.
	canonicalTarget := canonicalModulePath(dllPath)
	for _, modulePath := range paths {
		if canonicalModulePath(modulePath) == canonicalTarget {
			return true, nil
		}
	}
	return false, nil
}

func waitForPrivacyHookLoaded(process windows.Handle, dllPath string) error {
	started := time.Now()
	deadline := started.Add(privacyHookLoadTimeout)
	for {
		event, waitErr := windows.WaitForSingleObject(process, 0)
		if waitErr == nil && event == windows.WAIT_OBJECT_0 {
			return errPrivacyHookProcessExited
		}
		loaded, checkErr := processHasLoadedPrivacyHookDLL(process, dllPath)
		if checkErr == nil && loaded {
			return nil
		}
		if !time.Now().Before(deadline) {
			if checkErr != nil {
				return fmt.Errorf("privacy hook module verification failed: %w", checkErr)
			}
			return errPrivacyHookLoadTimeout
		}
		interval := privacyHookPollInterval
		if time.Since(started) < privacyHookFastPollWindow {
			interval = privacyHookFastPollInterval
		}
		time.Sleep(interval)
	}
}

// queueDLLInjectionAPC loads dllPath into the target process by writing the
// UTF-16 path into its address space and queuing LoadLibraryW(remoteAddr) as a
// user-mode APC on its primary thread. A remote thread must not be created
// while the process is still suspended because LdrInitializeProcess has not
// run and LoadLibraryW would crash. The queued APC runs during NtTestAlert
// immediately after ResumeThread, before the executable's entry point. On
// success the remote allocation is intentionally retained for LoadLibraryW.
func queueDLLInjectionAPC(processHandle, threadHandle windows.Handle, dllPath string) error {
	if processHandle == 0 {
		return errors.New("process handle is required")
	}
	if threadHandle == 0 {
		return errors.New("thread handle is required")
	}
	if dllPath == "" {
		return errors.New("dll path is required")
	}
	pathUTF16, err := windows.UTF16FromString(dllPath)
	if err != nil {
		return fmt.Errorf("encode dll path: %w", err)
	}
	pathSize := uintptr(len(pathUTF16) * 2)

	remoteAddr, _, allocErr := procVirtualAllocEx.Call(
		uintptr(processHandle),
		0,
		pathSize,
		uintptr(windows.MEM_COMMIT|windows.MEM_RESERVE),
		uintptr(windows.PAGE_READWRITE),
	)
	if remoteAddr == 0 {
		return fmt.Errorf("VirtualAllocEx failed: %w", allocErr)
	}
	freeRemote := func() {
		_, _, _ = procVirtualFreeEx.Call(uintptr(processHandle), remoteAddr, 0, uintptr(windows.MEM_RELEASE))
	}

	var written uintptr
	if err := windows.WriteProcessMemory(processHandle, remoteAddr, (*byte)(unsafe.Pointer(&pathUTF16[0])), pathSize, &written); err != nil {
		freeRemote()
		return fmt.Errorf("WriteProcessMemory failed: %w", err)
	}
	if written != pathSize {
		freeRemote()
		return fmt.Errorf("WriteProcessMemory wrote %d of %d bytes", written, pathSize)
	}

	if err := procLoadLibraryW.Find(); err != nil {
		freeRemote()
		return fmt.Errorf("resolve LoadLibraryW: %w", err)
	}
	if err := procQueueUserAPC.Find(); err != nil {
		freeRemote()
		return fmt.Errorf("resolve QueueUserAPC: %w", err)
	}

	queued, _, queueErr := procQueueUserAPC.Call(
		procLoadLibraryW.Addr(),
		uintptr(threadHandle),
		remoteAddr,
	)
	if queued == 0 {
		freeRemote()
		return fmt.Errorf("QueueUserAPC failed: %w", queueErr)
	}
	// Do not free remoteAddr: LoadLibraryW(remoteAddr) runs after ResumeThread.
	return nil
}

func runSpawnSuspended() int {
	reader := bufio.NewReaderSize(os.Stdin, 64*1024)
	line, err := readProtocolLine(reader)
	if err != nil || line == "" {
		emitSpawnError("INVALID_REQUEST", "failed to read spawn request from stdin")
		return 1
	}
	var req spawnRequest
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		emitSpawnError("INVALID_REQUEST", "invalid spawn request JSON")
		return 1
	}
	if err := validateSpawnRequest(&req); err != nil {
		emitSpawnError("INVALID_REQUEST", err.Error())
		return 1
	}

	applicationName, err := windows.UTF16PtrFromString(req.ExecutablePath)
	if err != nil {
		emitSpawnError("SPAWN_FAILED", "invalid executable path encoding")
		return 1
	}
	commandLine, err := windows.UTF16PtrFromString(buildCommandLine(req.ExecutablePath, req.Args))
	if err != nil {
		emitSpawnError("SPAWN_FAILED", "invalid command line encoding")
		return 1
	}
	var currentDir *uint16
	if req.Cwd != "" {
		currentDir, err = windows.UTF16PtrFromString(req.Cwd)
		if err != nil {
			emitSpawnError("SPAWN_FAILED", "invalid cwd encoding")
			return 1
		}
	}
	envBlock := buildEnvironmentBlock(req.Env)
	var environment *uint16
	if len(envBlock) > 0 {
		environment = &envBlock[0]
	}

	familyToken, err := createFamilyMarkedToken()
	if err != nil {
		emitSpawnError("FAMILY_MARK_FAILED", "create family-marked token: "+err.Error())
		return 1
	}
	defer familyToken.Close()

	var startup windows.StartupInfo
	startup.Cb = uint32(unsafe.Sizeof(startup))
	var processInfo windows.ProcessInformation
	// inheritHandles=false keeps every unrelated parent handle out of the
	// child; the process starts suspended so the elevated daemon can attach
	// its Job Object before any user code runs.
	creationFlags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT)
	createErr := windows.CreateProcessAsUser(familyToken, applicationName, commandLine, nil, nil, false, creationFlags, environment, currentDir, &startup, &processInfo)
	runtime.KeepAlive(applicationName)
	runtime.KeepAlive(commandLine)
	runtime.KeepAlive(currentDir)
	runtime.KeepAlive(environment)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(&startup)
	runtime.KeepAlive(familyToken)
	if createErr != nil {
		emitSpawnError("SPAWN_FAILED", "CreateProcessAsUser failed: "+createErr.Error())
		return 1
	}
	defer windows.CloseHandle(processInfo.Process)
	defer windows.CloseHandle(processInfo.Thread)

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(processInfo.Process, &creation, &exit, &kernel, &user); err != nil {
		_ = windows.TerminateProcess(processInfo.Process, 1)
		emitSpawnError("SPAWN_FAILED", "failed to read process creation time: "+err.Error())
		return 1
	}
	creationTime := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	emitJSON(spawnSpawnedMessage{
		Type:         "spawned",
		PID:          processInfo.ProcessId,
		CreationTime: flexUint64(creationTime),
	})

	resumed := false
	for {
		line, err := readProtocolLine(reader)
		if err != nil {
			// stdin closed before resume: never leave a suspended orphan behind.
			if !resumed {
				_ = windows.TerminateProcess(processInfo.Process, 1)
				_, _ = windows.WaitForSingleObject(processInfo.Process, 2000)
			}
			return 0
		}
		if line == "" {
			continue
		}
		var control spawnControl
		if err := json.Unmarshal([]byte(line), &control); err != nil {
			emitSpawnError("INVALID_REQUEST", "invalid control message JSON")
			continue
		}
		switch control.Op {
		case "resume":
			if resumed {
				emitJSON(spawnResumedMessage{Type: "resumed", OK: true, HookInjected: req.PrivacyHookDLL != ""})
				continue
			}
			hookRequested := req.PrivacyHookDLL != ""
			if hookRequested {
				if err := queueDLLInjectionAPC(processInfo.Process, processInfo.Thread, req.PrivacyHookDLL); err != nil {
					// Never resume a suspended child without the privacy hook: terminate
					// the process we created and fail the resume explicitly.
					terminateOwnedProcess(processInfo.Process)
					emitJSON(spawnResumedMessage{
						Type:         "resumed",
						OK:           false,
						Code:         privacyHookCodeInjectionFailed,
						Message:      "privacy hook injection failed: " + err.Error(),
						HookInjected: false,
						HookError:    err.Error(),
					})
					return 1
				}
			}
			if _, err := windows.ResumeThread(processInfo.Thread); err != nil {
				terminateOwnedProcess(processInfo.Process)
				resumedMessage := spawnResumedMessage{
					Type:    "resumed",
					OK:      false,
					Code:    "RESUME_FAILED",
					Message: err.Error(),
				}
				if hookRequested {
					resumedMessage.Code = privacyHookCodeInjectionFailed
					resumedMessage.HookInjected = false
					resumedMessage.HookError = "ResumeThread failed: " + err.Error()
				}
				emitJSON(resumedMessage)
				return 1
			}
			if hookRequested {
				if err := waitForPrivacyHookLoaded(processInfo.Process, req.PrivacyHookDLL); err != nil {
					terminateOwnedProcess(processInfo.Process)
					code := privacyHookCodeLoadFailed
					if errors.Is(err, errPrivacyHookLoadTimeout) {
						code = privacyHookCodeLoadTimeout
					}
					emitJSON(spawnResumedMessage{
						Type:         "resumed",
						OK:           false,
						Code:         code,
						Message:      err.Error(),
						HookInjected: false,
						HookError:    err.Error(),
					})
					return 1
				}
			}
			resumed = true
			emitJSON(spawnResumedMessage{Type: "resumed", OK: true, HookInjected: hookRequested})
			// Keep watching stdin so a late "kill" still terminates the child.
			go func() {
				for {
					line, err := readProtocolLine(reader)
					if err != nil {
						// stdin EOF: parent exited or crashed without sending kill.
						terminateOwnedProcess(processInfo.Process)
						return
					}
					if line == "" {
						continue
					}
					var lateControl spawnControl
					if json.Unmarshal([]byte(line), &lateControl) != nil {
						continue
					}
					if lateControl.Op == "kill" {
						_ = windows.TerminateProcess(processInfo.Process, 1)
						return
					}
				}
			}()
			_, _ = windows.WaitForSingleObject(processInfo.Process, windows.INFINITE)
			var exitCode uint32
			_ = windows.GetExitCodeProcess(processInfo.Process, &exitCode)
			emitJSON(spawnExitedMessage{Type: "exited", ExitCode: exitCode})
			return 0
		case "kill":
			_ = windows.TerminateProcess(processInfo.Process, 1)
			_, _ = windows.WaitForSingleObject(processInfo.Process, 2000)
			return 0
		default:
			emitSpawnError("INVALID_REQUEST", "unknown control op: "+control.Op)
		}
	}
}
