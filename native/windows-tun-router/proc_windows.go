//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableClassOwnerPIDAll = 5
	udpTableClassOwnerPID    = 1

	pcbSnapshotTTL        = 25 * time.Millisecond
	pidJobCacheTTL        = 200 * time.Millisecond
	pidJobCacheMaxEntries = 2048
)

var (
	modIPHlpAPI                 = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable     = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable     = modIPHlpAPI.NewProc("GetExtendedUdpTable")
	modKernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procIsProcessInJob          = modKernel32.NewProc("IsProcessInJob")
	procQueryInformationJobObj  = modKernel32.NewProc("QueryInformationJobObject")
)

const (
	jobObjectBasicAccountingInformationClass = 1
	jobObjectBasicProcessIDListClass         = 3
)

type jobObjectBasicAccountingInfo struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// decodeTablePort converts the network-byte-order port stored in the low 16
// bits of a DWORD in the Windows owner-PID tables into host byte order.
func decodeTablePort(raw uint32) uint16 {
	port := uint16(raw)
	return port>>8 | port<<8
}

type pcbEntry struct {
	local     netip.AddrPort
	remote    netip.AddrPort
	hasRemote bool
	pid       uint32
}

type pcbSnapshot struct {
	createdAt time.Time
	entries   []pcbEntry
}

// windowsProcessResolver maps an outbound (network, source, destination) tuple
// observed on the Wintun adapter to the PID that owns the corresponding host
// socket. Snapshots carry a short TTL and a miss forces a fresh query so that
// freshly ordered connections are attributed before the first payload packet.
type windowsProcessResolver struct {
	mu        sync.Mutex
	snapshots map[string]pcbSnapshot
	query     func(network string) ([]pcbEntry, error)
}

var errFlowOwnerNotFound = errors.New("no live socket owns this flow")

func newWindowsProcessResolver() *windowsProcessResolver {
	return &windowsProcessResolver{snapshots: make(map[string]pcbSnapshot), query: queryPCBEntries}
}

func (r *windowsProcessResolver) loadSnapshot(network string, forceRefresh bool) (pcbSnapshot, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !forceRefresh {
		if snap, ok := r.snapshots[network]; ok && time.Since(snap.createdAt) < pcbSnapshotTTL {
			return snap, true, nil
		}
	}
	entries, err := r.query(network)
	if err != nil {
		return pcbSnapshot{}, false, err
	}
	snap := pcbSnapshot{createdAt: time.Now(), entries: entries}
	r.snapshots[network] = snap
	return snap, false, nil
}

func queryPCBEntries(network string) ([]pcbEntry, error) {
	switch network {
	case "tcp":
		v4, err := queryExtendedTable(procGetExtendedTcpTable, windows.AF_INET, tcpTableClassOwnerPIDAll)
		if err != nil {
			return nil, err
		}
		v6, err := queryExtendedTable(procGetExtendedTcpTable, windows.AF_INET6, tcpTableClassOwnerPIDAll)
		if err != nil {
			return nil, err
		}
		return append(parseTCP4Table(v4), parseTCP6Table(v6)...), nil
	case "udp":
		v4, err := queryExtendedTable(procGetExtendedUdpTable, windows.AF_INET, udpTableClassOwnerPID)
		if err != nil {
			return nil, err
		}
		v6, err := queryExtendedTable(procGetExtendedUdpTable, windows.AF_INET6, udpTableClassOwnerPID)
		if err != nil {
			return nil, err
		}
		return append(parseUDP4Table(v4), parseUDP6Table(v6)...), nil
	default:
		return nil, errors.New("unsupported network: " + network)
	}
}

func queryExtendedTable(proc *windows.LazyProc, family uint32, tableClass uint32) ([]byte, error) {
	var size uint32
	r0, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(tableClass), 0)
	if r0 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r0 != 0 {
		return nil, syscall.Errno(r0)
	}
	if size == 0 {
		return nil, nil
	}
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		requested := size
		r0, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&requested)), 0, uintptr(family), uintptr(tableClass), 0)
		if r0 == 0 {
			if int(requested) < len(buf) {
				return buf[:requested], nil
			}
			return buf, nil
		}
		if r0 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, syscall.Errno(r0)
		}
		if requested <= size {
			requested = size * 2
		}
		size = requested
	}
	return nil, errors.New("extended socket table size changed repeatedly")
}

func parseTCP4Table(data []byte) []pcbEntry {
	if len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	const rowSize = 24
	if count <= 0 {
		return nil
	}
	if maxRows := (len(data) - 4) / rowSize; count > maxRows {
		count = maxRows
	}
	entries := make([]pcbEntry, 0, count)
	for i := 0; i < count; i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		var localAddr, remoteAddr [4]byte
		copy(localAddr[:], row[4:8])
		copy(remoteAddr[:], row[12:16])
		entries = append(entries, pcbEntry{
			local:     netip.AddrPortFrom(netip.AddrFrom4(localAddr), decodeTablePort(binary.LittleEndian.Uint32(row[8:12]))),
			remote:    netip.AddrPortFrom(netip.AddrFrom4(remoteAddr), decodeTablePort(binary.LittleEndian.Uint32(row[16:20]))),
			hasRemote: true,
			pid:       binary.LittleEndian.Uint32(row[20:24]),
		})
	}
	return entries
}

func parseTCP6Table(data []byte) []pcbEntry {
	if len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	const rowSize = 56
	if count <= 0 {
		return nil
	}
	if maxRows := (len(data) - 4) / rowSize; count > maxRows {
		count = maxRows
	}
	entries := make([]pcbEntry, 0, count)
	for i := 0; i < count; i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		var localAddr, remoteAddr [16]byte
		copy(localAddr[:], row[0:16])
		copy(remoteAddr[:], row[24:40])
		entries = append(entries, pcbEntry{
			local:     normalizeAddrPort(netip.AddrPortFrom(netip.AddrFrom16(localAddr), decodeTablePort(binary.LittleEndian.Uint32(row[20:24])))),
			remote:    normalizeAddrPort(netip.AddrPortFrom(netip.AddrFrom16(remoteAddr), decodeTablePort(binary.LittleEndian.Uint32(row[44:48])))),
			hasRemote: true,
			pid:       binary.LittleEndian.Uint32(row[52:56]),
		})
	}
	return entries
}

func parseUDP4Table(data []byte) []pcbEntry {
	if len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	const rowSize = 12
	if count <= 0 {
		return nil
	}
	if maxRows := (len(data) - 4) / rowSize; count > maxRows {
		count = maxRows
	}
	entries := make([]pcbEntry, 0, count)
	for i := 0; i < count; i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		var localAddr [4]byte
		copy(localAddr[:], row[0:4])
		entries = append(entries, pcbEntry{
			local: netip.AddrPortFrom(netip.AddrFrom4(localAddr), decodeTablePort(binary.LittleEndian.Uint32(row[4:8]))),
			pid:   binary.LittleEndian.Uint32(row[8:12]),
		})
	}
	return entries
}

func parseUDP6Table(data []byte) []pcbEntry {
	if len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	const rowSize = 28
	if count <= 0 {
		return nil
	}
	if maxRows := (len(data) - 4) / rowSize; count > maxRows {
		count = maxRows
	}
	entries := make([]pcbEntry, 0, count)
	for i := 0; i < count; i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		var localAddr [16]byte
		copy(localAddr[:], row[0:16])
		entries = append(entries, pcbEntry{
			local: normalizeAddrPort(netip.AddrPortFrom(netip.AddrFrom16(localAddr), decodeTablePort(binary.LittleEndian.Uint32(row[20:24])))),
			pid:   binary.LittleEndian.Uint32(row[24:28]),
		})
	}
	return entries
}

type pcbMatchKind uint8

const (
	pcbMatchNone pcbMatchKind = iota
	pcbMatchExact
	pcbMatchLocalFallback
	pcbMatchWildcardFallback
)

func matchPCBEntry(entries []pcbEntry, network string, source, destination netip.AddrPort) (pcbEntry, pcbMatchKind) {
	srcAddr := source.Addr()
	if !srcAddr.IsValid() {
		return pcbEntry{}, pcbMatchNone
	}
	var localFB, wildcardFB pcbEntry
	var hasLocalFB, hasWildcardFB bool
	for _, entry := range entries {
		// PID 0 marks a socket without a live owner (for example TIME_WAIT).
		if entry.pid == 0 {
			continue
		}
		if entry.local.Port() != source.Port() || entry.local.Addr().BitLen() != srcAddr.BitLen() {
			continue
		}
		remoteMatches := destination.IsValid() && entry.hasRemote && entry.remote.IsValid() &&
			entry.remote.Port() == destination.Port() && entry.remote.Addr() == destination.Addr()
		if entry.local.Addr() == srcAddr {
			if !entry.hasRemote || remoteMatches {
				return entry, pcbMatchExact
			}
			if !destination.IsValid() {
				return entry, pcbMatchExact
			}
		}
		if network == "tcp" {
			// During SYN_SENT the local address can still be unspecified.
			if !hasWildcardFB && entry.local.Addr().IsUnspecified() && remoteMatches {
				hasWildcardFB = true
				wildcardFB = entry
			}
			continue
		}
		if !hasLocalFB && entry.local.Addr() == srcAddr {
			hasLocalFB = true
			localFB = entry
		}
		if !hasWildcardFB && entry.local.Addr().IsUnspecified() {
			hasWildcardFB = true
			wildcardFB = entry
		}
	}
	if hasLocalFB {
		return localFB, pcbMatchLocalFallback
	}
	if hasWildcardFB {
		return wildcardFB, pcbMatchWildcardFallback
	}
	return pcbEntry{}, pcbMatchNone
}

// lookupPID returns the live owner of a flow. A failed or stale lookup is
// retried once against a fresh table; any remaining failure is reported so the
// caller can fail closed instead of assuming an ordinary host process.
func (r *windowsProcessResolver) lookupPID(network string, source, destination netip.AddrPort) (uint32, error) {
	source = normalizeAddrPort(source)
	destination = normalizeAddrPort(destination)
	lastErr := errFlowOwnerNotFound
	for attempt := 0; attempt < 2; attempt++ {
		snap, fromCache, err := r.loadSnapshot(network, attempt > 0)
		if err != nil {
			lastErr = err
			continue
		}
		entry, kind := matchPCBEntry(snap.entries, network, source, destination)
		if fromCache && kind != pcbMatchExact {
			continue
		}
		if kind == pcbMatchNone {
			return 0, errFlowOwnerNotFound
		}
		return entry.pid, nil
	}
	return 0, lastErr
}

type processKey struct {
	pid          uint32
	creationTime uint64
}

type pidJobCacheEntry struct {
	sessionID string
	matched   bool
	createdAt time.Time
}

// windowsJobManager owns the per-session Job Object handles and answers which
// session (if any) a host PID belongs to. Cache entries are dropped on every
// session mutation so a freshly attached process is never misclassified.
type windowsJobManager struct {
	mu         sync.Mutex
	sessions   map[string]windows.Handle
	attachedAt map[string]time.Time
	cache      map[processKey]pidJobCacheEntry
}

func newWindowsJobManager() *windowsJobManager {
	return &windowsJobManager{
		sessions:   make(map[string]windows.Handle),
		attachedAt: make(map[string]time.Time),
		cache:      make(map[processKey]pidJobCacheEntry),
	}
}

func createSessionJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	// KILL_ON_JOB_CLOSE guarantees the whole process family dies with the
	// daemon. Breakaway flags are deliberately left unset so children cannot
	// escape the job with CREATE_BREAKAWAY_FROM_JOB.
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func processIdentityFromHandle(handle windows.Handle, pid uint32) (processKey, bool) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		return processKey{}, false
	}
	if exit.LowDateTime != 0 || exit.HighDateTime != 0 {
		return processKey{}, false
	}
	created := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	if created == 0 {
		return processKey{}, false
	}
	return processKey{pid: pid, creationTime: created}, true
}

func isProcessInJob(process windows.Handle, job windows.Handle) (bool, error) {
	var member uint32
	r1, _, callErr := procIsProcessInJob.Call(uintptr(process), uintptr(job), uintptr(unsafe.Pointer(&member)))
	if r1 == 0 {
		if callErr == nil || callErr == syscall.Errno(0) {
			callErr = errors.New("IsProcessInJob failed")
		}
		return false, callErr
	}
	return member != 0, nil
}

func verifyAndAttachProcess(pid uint32, expectedCreationTime uint64, job windows.Handle) error {
	if pid == 0 || job == 0 {
		return errors.New("invalid process or job handle")
	}
	if expectedCreationTime == 0 {
		return errors.New("process creation time is required")
	}
	handle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)
	key, ok := processIdentityFromHandle(handle, pid)
	if !ok {
		return fmt.Errorf("process %d is unavailable or already exited", pid)
	}
	if key.creationTime != expectedCreationTime {
		return errors.New("process creation time mismatch")
	}
	if err := windows.AssignProcessToJobObject(job, handle); err != nil {
		return fmt.Errorf("assign process to job object: %w", err)
	}
	member, err := isProcessInJob(handle, job)
	if err != nil || !member {
		return errors.New("process job membership verification failed")
	}
	return nil
}

func (m *windowsJobManager) add(sessionID string, job windows.Handle) error {
	if sessionID == "" || job == 0 {
		return errors.New("invalid session job")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.sessions[sessionID]; exists {
		return errors.New("session already registered")
	}
	m.sessions[sessionID] = job
	m.attachedAt[sessionID] = time.Now()
	clear(m.cache)
	return nil
}

func jobActiveProcessCount(job windows.Handle) (uint32, error) {
	if job == 0 {
		return 0, errors.New("invalid job handle")
	}
	var info jobObjectBasicAccountingInfo
	var retLen uint32
	r1, _, err := procQueryInformationJobObj.Call(
		uintptr(job),
		uintptr(jobObjectBasicAccountingInformationClass),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		return 0, err
	}
	return info.ActiveProcesses, nil
}

func (m *windowsJobManager) emptySessions(minAge time.Duration) []string {
	m.mu.Lock()
	type candidate struct {
		id  string
		job windows.Handle
	}
	now := time.Now()
	var candidates []candidate
	for id, job := range m.sessions {
		if now.Sub(m.attachedAt[id]) >= minAge {
			candidates = append(candidates, candidate{id: id, job: job})
		}
	}
	m.mu.Unlock()

	var empty []string
	for _, c := range candidates {
		count, err := jobActiveProcessCount(c.job)
		if err == nil && count == 0 {
			empty = append(empty, c.id)
		}
	}
	return empty
}

func (m *windowsJobManager) count() int {
	m.mu.Lock()
	n := len(m.sessions)
	m.mu.Unlock()
	return n
}

func (m *windowsJobManager) isPIDInJobs(pid uint32) (string, bool) {
	sessionID, managed, err := m.sessionForPID(pid)
	return sessionID, err == nil && managed
}

// sessionForPID reports which registered session a live process belongs to. An
// error means membership could not be established, which is not evidence that
// the process is an ordinary host process.
func (m *windowsJobManager) sessionForPID(pid uint32) (string, bool, error) {
	if pid == 0 {
		return "", false, errors.New("invalid pid")
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			// The Job Objects are ours, so their member lists stay readable
			// even when a protected process refuses to be opened.
			return m.sessionFromJobLists(pid)
		}
		return "", false, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)
	key, alive := processIdentityFromHandle(handle, pid)
	if !alive {
		return "", false, fmt.Errorf("process %d is unavailable or already exited", pid)
	}
	now := time.Now()
	m.mu.Lock()
	if entry, ok := m.cache[key]; ok && now.Sub(entry.createdAt) < pidJobCacheTTL {
		_, sessionExists := m.sessions[entry.sessionID]
		if !entry.matched || sessionExists {
			m.mu.Unlock()
			return entry.sessionID, entry.matched, nil
		}
	}
	jobs := m.jobsLocked()
	m.mu.Unlock()

	sessionID := ""
	var memberErr error
	for id, job := range jobs {
		member, err := isProcessInJob(handle, job)
		if err != nil {
			memberErr = err
			continue
		}
		if member {
			sessionID = id
			break
		}
	}
	if sessionID == "" && memberErr != nil {
		return "", false, fmt.Errorf("query job membership of process %d: %w", pid, memberErr)
	}
	m.mu.Lock()
	if len(m.cache) >= pidJobCacheMaxEntries {
		clear(m.cache)
	}
	m.cache[key] = pidJobCacheEntry{sessionID: sessionID, matched: sessionID != "", createdAt: now}
	m.mu.Unlock()
	return sessionID, sessionID != "", nil
}

func (m *windowsJobManager) jobsLocked() map[string]windows.Handle {
	jobs := make(map[string]windows.Handle, len(m.sessions))
	for id, job := range m.sessions {
		jobs[id] = job
	}
	return jobs
}

func (m *windowsJobManager) sessionFromJobLists(pid uint32) (string, bool, error) {
	m.mu.Lock()
	jobs := m.jobsLocked()
	m.mu.Unlock()
	var listErr error
	for id, job := range jobs {
		pids, err := jobProcessIDs(job)
		if err != nil {
			listErr = err
			continue
		}
		for _, member := range pids {
			if member == uintptr(pid) {
				return id, true, nil
			}
		}
	}
	if listErr != nil {
		return "", false, fmt.Errorf("list job members: %w", listErr)
	}
	return "", false, nil
}

// jobProcessIDs reads JOBOBJECT_BASIC_PROCESS_ID_LIST: two DWORD counters
// followed by pointer-sized process IDs.
func jobProcessIDs(job windows.Handle) ([]uintptr, error) {
	const headerWords = int(8 / unsafe.Sizeof(uintptr(0)))
	for capacity := 256; capacity <= 1<<16; capacity *= 4 {
		buf := make([]uintptr, headerWords+capacity)
		r1, _, callErr := procQueryInformationJobObj.Call(
			uintptr(job),
			uintptr(jobObjectBasicProcessIDListClass),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf))*unsafe.Sizeof(buf[0]),
			0,
		)
		if r1 == 0 {
			if errors.Is(callErr, windows.ERROR_MORE_DATA) {
				continue
			}
			return nil, callErr
		}
		counters := (*[2]uint32)(unsafe.Pointer(&buf[0]))
		assigned, listed := int(counters[0]), int(counters[1])
		if listed < assigned || listed > capacity {
			continue
		}
		return buf[headerWords : headerWords+listed], nil
	}
	return nil, errors.New("job process list is too large")
}

func (m *windowsJobManager) terminate(sessionID string) bool {
	m.mu.Lock()
	job, ok := m.sessions[sessionID]
	if ok {
		delete(m.sessions, sessionID)
		delete(m.attachedAt, sessionID)
	}
	clear(m.cache)
	m.mu.Unlock()
	if !ok {
		return false
	}
	if job != 0 {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
	}
	return true
}

func (m *windowsJobManager) terminateAll() int {
	m.mu.Lock()
	jobs := make([]windows.Handle, 0, len(m.sessions))
	for id, job := range m.sessions {
		jobs = append(jobs, job)
		delete(m.sessions, id)
		delete(m.attachedAt, id)
	}
	clear(m.cache)
	m.mu.Unlock()
	for _, job := range jobs {
		if job != 0 {
			_ = windows.TerminateJobObject(job, 1)
			_ = windows.CloseHandle(job)
		}
	}
	return len(jobs)
}

func isProcessElevated() bool {
	var elevated uint32
	var returned uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &returned)
	return err == nil && elevated != 0
}

