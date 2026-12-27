//go:build windows

package browser

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	th32csSnapProcess      = 0x00000002
	processCreateThread    = 0x0002
	processVMOperation     = 0x0008
	processVMRead          = 0x0010
	processVMWrite         = 0x0020
	processQueryInfo       = 0x0400
	memCommit              = 0x1000
	memReserve             = 0x2000
	memRelease             = 0x8000
	pageReadWrite          = 0x04
	errorNoMoreFiles       = syscall.Errno(18)
)

var (
	modNtdllWindows                      = syscall.NewLazyDLL("ntdll.dll")
	modKernel32Windows                   = syscall.NewLazyDLL("kernel32.dll")
	procNtQueryInformationProcessWindows = modNtdllWindows.NewProc("NtQueryInformationProcess")
	procReadProcessMemoryWindows         = modKernel32Windows.NewProc("ReadProcessMemory")
	procWriteProcessMemoryWindows        = modKernel32Windows.NewProc("WriteProcessMemory")
	procLoadLibraryWWindows              = modKernel32Windows.NewProc("LoadLibraryW")
	procVirtualAllocExWindows            = modKernel32Windows.NewProc("VirtualAllocEx")
	procVirtualFreeExWindows             = modKernel32Windows.NewProc("VirtualFreeEx")
	procCreateRemoteThreadWindows        = modKernel32Windows.NewProc("CreateRemoteThread")
	procGetExitCodeThreadWindows         = modKernel32Windows.NewProc("GetExitCodeThread")
)

type processBasicInformationWindows struct {
	Reserved1       uintptr
	PebBaseAddress  uintptr
	Reserved2       [2]uintptr
	UniqueProcessID uintptr
	Reserved3       uintptr
}

type unicodeStringWindows struct {
	Length        uint16
	MaximumLength uint16
	Buffer        uintptr
}

func injectProtocolGuardWindows(userDataDir, dllPath string) error {
	dllPath = strings.TrimSpace(dllPath)
	if dllPath == "" {
		return nil
	}
	if _, err := os.Stat(dllPath); err != nil {
		return fmt.Errorf("stat protocol guard DLL %s: %w", dllPath, err)
	}
	absDLLPath, err := filepath.Abs(dllPath)
	if err != nil {
		return fmt.Errorf("resolve protocol guard DLL path: %w", err)
	}

	normalizedUserDataDir := normalizeWindowsCommandLinePath(userDataDir)
	if normalizedUserDataDir == "" {
		return fmt.Errorf("protocol guard user data directory is empty")
	}

	const maxSnapshotAttempts = 6
	var matchedPIDs []uint32
	for attempt := 0; attempt < maxSnapshotAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		pids, err := findProtocolGuardChromePIDsWindows(normalizedUserDataDir)
		if err != nil {
			return err
		}
		matchedPIDs = pids
		if len(matchedPIDs) > 0 {
			break
		}
	}
	if len(matchedPIDs) == 0 {
		return fmt.Errorf("protocol guard found no chrome.exe process for user data directory %s", normalizedUserDataDir)
	}

	var firstErr error
	for _, pid := range matchedPIDs {
		if err := injectDLLIntoProcessWindows(pid, absDLLPath, normalizedUserDataDir); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("inject protocol guard into pid %d: %w", pid, err)
		}
	}
	return firstErr
}

func findProtocolGuardChromePIDsWindows(normalizedUserDataDir string) ([]uint32, error) {
	snapshot, err := syscall.CreateToolhelp32Snapshot(th32csSnapProcess, 0)
	if err != nil {
		return nil, fmt.Errorf("create process snapshot: %w", err)
	}
	defer syscall.CloseHandle(snapshot)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snapshot, &entry); err != nil {
		return nil, fmt.Errorf("enumerate first process: %w", err)
	}

	var matchedPIDs []uint32
	for {
		exeName := syscall.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(exeName, "chrome.exe") && entry.ProcessID != 0 {
			processHandle, openErr := syscall.OpenProcess(
				processQueryInfo|processVMRead,
				false,
				entry.ProcessID,
			)
			if openErr == nil {
				commandLine, cmdErr := queryProcessCommandLineWindows(processHandle)
				_ = syscall.CloseHandle(processHandle)
				if cmdErr == nil && commandLineMatchesProtocolGuard(commandLine, normalizedUserDataDir) {
					matchedPIDs = append(matchedPIDs, entry.ProcessID)
				}
			}
		}

		if err := syscall.Process32Next(snapshot, &entry); err != nil {
			if err == errorNoMoreFiles {
				break
			}
			return nil, fmt.Errorf("enumerate next process: %w", err)
		}
	}
	return matchedPIDs, nil
}

func commandLineMatchesProtocolGuard(commandLine, normalizedUserDataDir string) bool {
	if normalizedUserDataDir == "" {
		return false
	}
	normalizedCommandLine := strings.ToLower(commandLine)
	normalizedCommandLine = strings.ReplaceAll(normalizedCommandLine, "/", "\\")
	return strings.Contains(normalizedCommandLine, normalizedUserDataDir) &&
		!strings.Contains(normalizedCommandLine, "--type=")
}

func normalizeWindowsCommandLinePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	normalized := filepath.Clean(value)
	normalized = strings.ToLower(normalized)
	return strings.ReplaceAll(normalized, "/", "\\")
}

func queryProcessCommandLineWindows(processHandle syscall.Handle) (string, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return "", fmt.Errorf("unsupported pointer size %d", unsafe.Sizeof(uintptr(0)))
	}
	if err := procNtQueryInformationProcessWindows.Find(); err != nil {
		return "", fmt.Errorf("find NtQueryInformationProcess: %w", err)
	}

	var basicInfo processBasicInformationWindows
	var returnLength uint32
	status, _, _ := procNtQueryInformationProcessWindows.Call(
		uintptr(processHandle),
		0,
		uintptr(unsafe.Pointer(&basicInfo)),
		unsafe.Sizeof(basicInfo),
		uintptr(unsafe.Pointer(&returnLength)),
	)
	if uint32(status) != 0 {
		return "", fmt.Errorf("NtQueryInformationProcess returned status 0x%x", uint32(status))
	}
	if basicInfo.PebBaseAddress == 0 {
		return "", fmt.Errorf("process PEB address is zero")
	}

	var processParameters uintptr
	if err := readProcessMemoryWindows(processHandle, basicInfo.PebBaseAddress+0x20, unsafe.Pointer(&processParameters), unsafe.Sizeof(processParameters)); err != nil {
		return "", fmt.Errorf("read process parameters pointer: %w", err)
	}
	if processParameters == 0 {
		return "", fmt.Errorf("process parameters pointer is zero")
	}

	var commandLine unicodeStringWindows
	if err := readProcessMemoryWindows(processHandle, processParameters+0x70, unsafe.Pointer(&commandLine), unsafe.Sizeof(commandLine)); err != nil {
		return "", fmt.Errorf("read command line descriptor: %w", err)
	}
	if commandLine.Length == 0 || commandLine.Buffer == 0 {
		return "", nil
	}
	if commandLine.Length%2 != 0 {
		return "", fmt.Errorf("invalid command line byte length %d", commandLine.Length)
	}

	buffer := make([]uint16, int(commandLine.Length/2)+1)
	if err := readProcessMemoryWindows(processHandle, commandLine.Buffer, unsafe.Pointer(&buffer[0]), uintptr(commandLine.Length)); err != nil {
		return "", fmt.Errorf("read command line buffer: %w", err)
	}
	return syscall.UTF16ToString(buffer), nil
}

func readProcessMemoryWindows(processHandle syscall.Handle, address uintptr, destination unsafe.Pointer, size uintptr) error {
	if err := procReadProcessMemoryWindows.Find(); err != nil {
		return fmt.Errorf("find ReadProcessMemory: %w", err)
	}
	var bytesRead uintptr
	result, _, callErr := procReadProcessMemoryWindows.Call(
		uintptr(processHandle),
		address,
		uintptr(destination),
		size,
		uintptr(unsafe.Pointer(&bytesRead)),
	)
	if result == 0 {
		if callErr != nil {
			return fmt.Errorf("ReadProcessMemory: %w", callErr)
		}
		return fmt.Errorf("ReadProcessMemory returned false")
	}
	if bytesRead != size {
		return fmt.Errorf("ReadProcessMemory read %d of %d bytes", bytesRead, size)
	}
	return nil
}

func injectDLLIntoProcessWindows(pid uint32, dllPath, normalizedUserDataDir string) error {
	processHandle, err := syscall.OpenProcess(
		processCreateThread|
			processQueryInfo|
			processVMOperation|
			processVMWrite|
			processVMRead,
		false,
		pid,
	)
	if err != nil {
		return fmt.Errorf("OpenProcess: %w", err)
	}
	defer syscall.CloseHandle(processHandle)

	commandLine, err := queryProcessCommandLineWindows(processHandle)
	if err != nil {
		return fmt.Errorf("re-verify process command line: %w", err)
	}
	if !commandLineMatchesProtocolGuard(commandLine, normalizedUserDataDir) {
		return fmt.Errorf("process %d no longer hosts user data directory %s", pid, normalizedUserDataDir)
	}

	dllPathUTF16, err := syscall.UTF16FromString(dllPath)
	if err != nil {
		return fmt.Errorf("encode DLL path: %w", err)
	}
	size := uintptr(len(dllPathUTF16)) * unsafe.Sizeof(dllPathUTF16[0])

	remoteMemory, err := virtualAllocExWindows(
		processHandle,
		size,
		memCommit|memReserve,
		pageReadWrite,
	)
	if err != nil {
		return err
	}
	freeRemoteMemory := true
	defer func() {
		if freeRemoteMemory {
			_ = virtualFreeExWindows(processHandle, remoteMemory)
		}
	}()

	var bytesWritten uintptr
	if err := procWriteProcessMemoryWindows.Find(); err != nil {
		return fmt.Errorf("find WriteProcessMemory: %w", err)
	}
	writtenOK, _, writeErr := procWriteProcessMemoryWindows.Call(
		uintptr(processHandle),
		remoteMemory,
		uintptr(unsafe.Pointer(&dllPathUTF16[0])),
		size,
		uintptr(unsafe.Pointer(&bytesWritten)),
	)
	if writtenOK == 0 {
		return fmt.Errorf("WriteProcessMemory: %w", writeErr)
	}
	if bytesWritten != size {
		return fmt.Errorf("WriteProcessMemory wrote %d of %d bytes", bytesWritten, size)
	}

	if err := procLoadLibraryWWindows.Find(); err != nil {
		return fmt.Errorf("find LoadLibraryW: %w", err)
	}
	threadHandle, err := createRemoteThreadWindows(processHandle, procLoadLibraryWWindows.Addr(), remoteMemory)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(threadHandle)

	waitResult, err := syscall.WaitForSingleObject(threadHandle, 3000)
	if err != nil {
		// The remote thread may still be reading the DLL path buffer.
		freeRemoteMemory = false
		return fmt.Errorf("WaitForSingleObject: %w", err)
	}
	if waitResult != syscall.WAIT_OBJECT_0 {
		// The remote thread may still be reading the DLL path buffer.
		freeRemoteMemory = false
		if waitResult == uint32(syscall.WAIT_TIMEOUT) {
			return fmt.Errorf("WaitForSingleObject timed out")
		}
		return fmt.Errorf("WaitForSingleObject returned %d", waitResult)
	}

	if err := procGetExitCodeThreadWindows.Find(); err != nil {
		return fmt.Errorf("find GetExitCodeThread: %w", err)
	}
	var exitCode uint32
	getExitOK, _, getExitErr := procGetExitCodeThreadWindows.Call(
		uintptr(threadHandle),
		uintptr(unsafe.Pointer(&exitCode)),
	)
	if getExitOK == 0 {
		if getExitErr != nil {
			return fmt.Errorf("GetExitCodeThread: %w", getExitErr)
		}
		return fmt.Errorf("GetExitCodeThread returned false")
	}
	if exitCode == 0 {
		return fmt.Errorf("LoadLibraryW returned NULL")
	}

	if err := virtualFreeExWindows(processHandle, remoteMemory); err != nil {
		return err
	}
	freeRemoteMemory = false
	return nil
}

func virtualAllocExWindows(processHandle syscall.Handle, size uintptr, allocationType, protect uint32) (uintptr, error) {
	if err := procVirtualAllocExWindows.Find(); err != nil {
		return 0, fmt.Errorf("find VirtualAllocEx: %w", err)
	}
	address, _, callErr := procVirtualAllocExWindows.Call(
		uintptr(processHandle),
		0,
		size,
		uintptr(allocationType),
		uintptr(protect),
	)
	if address == 0 {
		if callErr != nil {
			return 0, fmt.Errorf("VirtualAllocEx: %w", callErr)
		}
		return 0, fmt.Errorf("VirtualAllocEx returned NULL")
	}
	return address, nil
}

func virtualFreeExWindows(processHandle syscall.Handle, address uintptr) error {
	if err := procVirtualFreeExWindows.Find(); err != nil {
		return fmt.Errorf("find VirtualFreeEx: %w", err)
	}
	result, _, callErr := procVirtualFreeExWindows.Call(
		uintptr(processHandle),
		address,
		0,
		uintptr(memRelease),
	)
	if result == 0 {
		if callErr != nil {
			return fmt.Errorf("VirtualFreeEx: %w", callErr)
		}
		return fmt.Errorf("VirtualFreeEx returned false")
	}
	return nil
}

func createRemoteThreadWindows(processHandle syscall.Handle, startAddress, parameter uintptr) (syscall.Handle, error) {
	if err := procCreateRemoteThreadWindows.Find(); err != nil {
		return 0, fmt.Errorf("find CreateRemoteThread: %w", err)
	}
	handle, _, callErr := procCreateRemoteThreadWindows.Call(
		uintptr(processHandle),
		0,
		0,
		startAddress,
		parameter,
		0,
		0,
	)
	if handle == 0 {
		if callErr != nil {
			return 0, fmt.Errorf("CreateRemoteThread: %w", callErr)
		}
		return 0, fmt.Errorf("CreateRemoteThread returned NULL")
	}
	return syscall.Handle(handle), nil
}
