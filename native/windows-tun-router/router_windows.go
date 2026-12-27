//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"golang.org/x/sys/windows"
)

type socksRoute struct {
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (r socksRoute) valid() bool {
	if r.Port == 0 || r.Username == "" || r.Password == "" {
		return false
	}
	addr, err := netip.ParseAddr(r.Host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func validSessionID(id string) bool {
	if len(id) == 0 || len(id) > 160 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

type flowKey struct {
	network string
	src     netip.AddrPort
	dst     netip.AddrPort
}

type sessionPolicy struct {
	blocked     bool
	route       socksRoute
	blockedExes []string
}

type sessionStatus struct {
	SessionID string `json:"sessionId"`
	Blocked   bool   `json:"blocked"`
}

type flowDecision struct {
	createdAt time.Time
	managed   bool
	blocked   bool
	sessionID string
	route     socksRoute
	pid       uint32
}

const (
	flowHighWaterMark     = 4096
	flowLowWaterMark      = 3072
	flowStaleAge          = 15 * time.Second
	flowPruneInterval     = 30 * time.Second
	tcpIdleTimeout        = 10 * time.Minute
	tcpDrainTimeout       = 5 * time.Second
	pidExeCacheTTL        = 2 * time.Second
	pidExeCacheMaxEntries = 512
	jobProcessIDListLimit = 128
)

type pidExeCacheEntry struct {
	path      string
	fetchedAt time.Time
}

type jobProcessIDList struct {
	NumberOfAssignedProcesses uint32
	NumberOfProcessIdsInList  uint32
	ProcessIdList             [jobProcessIDListLimit]uintptr
}

// jobSplitHandler implements tun.HandlerEx. Traffic whose owning PID belongs to
// a registered Job Object is a managed session and is either proxied over the
// session's loopback SOCKS5 route (IPv4 TCP only) or dropped fail-closed.
// Everything else is an ordinary host process and is dialed directly through
// the current physical default interface.
type jobSplitHandler struct {
	selfPID  uint32
	resolver *windowsProcessResolver
	jobs     *windowsJobManager
	direct   *directRuleMatcher
	finder   control.InterfaceFinder
	monitor  tun.DefaultInterfaceMonitor

	routeMu  sync.RWMutex
	sessions map[string]sessionPolicy

	unmanagedMu          sync.RWMutex
	blockedUnmanagedExes map[string]int
	pidExeCache          map[uint32]pidExeCacheEntry

	blockedLogMu      sync.Mutex
	blockedLoggedPIDs map[uint32]struct{}

	flowMu sync.Mutex
	flows  map[flowKey]flowDecision

	pruneMu   sync.Mutex
	pruneStop chan struct{}
	pruneDone chan struct{}
}

func newJobSplitHandler(finder control.InterfaceFinder, monitor tun.DefaultInterfaceMonitor) *jobSplitHandler {
	handler := &jobSplitHandler{
		selfPID:  uint32(os.Getpid()),
		resolver: newWindowsProcessResolver(),
		jobs:     newWindowsJobManager(),
		direct:   newDirectRuleMatcher(),
		finder:   finder,
		monitor:  monitor,
		sessions: make(map[string]sessionPolicy),
		flows:    make(map[flowKey]flowDecision),

		blockedUnmanagedExes: make(map[string]int),
		pidExeCache:          make(map[uint32]pidExeCacheEntry),
		blockedLoggedPIDs:    make(map[uint32]struct{}),
	}
	handler.startPrune()
	return handler
}

func normalizeExecutablePath(executablePath string) string {
	cleaned := strings.TrimSpace(executablePath)
	if cleaned == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(cleaned))
}

func collectStrictMatchingAppExecutables(executablePath string) []string {
	normalized := normalizeExecutablePath(executablePath)
	if normalized == "" {
		return nil
	}
	cleaned := filepath.Clean(strings.TrimSpace(executablePath))
	candidates := []string{normalized}
	seen := map[string]struct{}{normalized: {}}
	add := func(candidate string) {
		key := normalizeExecutablePath(candidate)
		if key == "" {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		candidates = append(candidates, key)
	}

	baseName := filepath.Base(cleaned)
	parentDir := filepath.Dir(cleaned)
	if parentName := filepath.Base(parentDir); strings.HasPrefix(strings.ToLower(parentName), "app-") {
		add(filepath.Join(filepath.Dir(parentDir), baseName))
		return candidates
	}

	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return candidates
	}
	var appExecutables []string
	for _, entry := range entries {
		if !strings.HasPrefix(strings.ToLower(entry.Name()), "app-") {
			continue
		}
		candidate := filepath.Join(parentDir, entry.Name(), baseName)
		if info, statErr := os.Stat(candidate); statErr != nil || info.IsDir() {
			continue
		}
		appExecutables = append(appExecutables, candidate)
	}
	sort.Strings(appExecutables)
	for _, candidate := range appExecutables {
		add(candidate)
	}
	return candidates
}

func queryProcessExecutablePath(pid uint32) (string, bool) {
	if pid == 0 {
		return "", false
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(process)
	size := uint32(1024)
	for attempt := 0; attempt < 3; attempt++ {
		buffer := make([]uint16, size)
		err = windows.QueryFullProcessImageName(process, 0, &buffer[0], &size)
		if err == nil {
			normalized := normalizeExecutablePath(windows.UTF16ToString(buffer[:size]))
			return normalized, normalized != ""
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || size <= uint32(len(buffer)) || size > 32768 {
			return "", false
		}
	}
	return "", false
}

func jobActiveProcessIDs(job windows.Handle) []uint32 {
	if job == 0 {
		return nil
	}
	var list jobProcessIDList
	var returned uint32
	err := windows.QueryInformationJobObject(
		job,
		windows.JobObjectBasicProcessIdList,
		uintptr(unsafe.Pointer(&list)),
		uint32(unsafe.Sizeof(list)),
		&returned,
	)
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return nil
	}
	count := int(list.NumberOfProcessIdsInList)
	if count > len(list.ProcessIdList) {
		count = len(list.ProcessIdList)
	}
	if count == 0 && list.NumberOfAssignedProcesses > 0 {
		count = int(list.NumberOfAssignedProcesses)
		if count > len(list.ProcessIdList) {
			count = len(list.ProcessIdList)
		}
	}
	out := make([]uint32, 0, count)
	for i := 0; i < count; i++ {
		pid := uint32(list.ProcessIdList[i])
		if pid != 0 {
			out = append(out, pid)
		}
	}
	return out
}

func (h *jobSplitHandler) collectSessionBlockedExecutableCandidates(job windows.Handle, executablePaths []string) []string {
	seen := make(map[string]struct{})
	var candidates []string
	addExecutables := func(executablePath string) {
		for _, executable := range collectStrictMatchingAppExecutables(executablePath) {
			normalized := normalizeExecutablePath(executable)
			if normalized == "" {
				continue
			}
			if _, ok := seen[normalized]; ok {
				continue
			}
			seen[normalized] = struct{}{}
			candidates = append(candidates, executable)
		}
	}
	for _, executablePath := range executablePaths {
		if strings.TrimSpace(executablePath) != "" {
			addExecutables(executablePath)
		}
	}
	if len(candidates) == 0 {
		for _, pid := range jobActiveProcessIDs(job) {
			if executablePath, ok := queryProcessExecutablePath(pid); ok {
				addExecutables(executablePath)
			}
		}
	}
	return candidates
}

func (h *jobSplitHandler) retainBlockedUnmanagedExecutables(executables []string) []string {
	normalized := make([]string, 0, len(executables))
	seen := make(map[string]struct{}, len(executables))
	for _, executable := range executables {
		key := normalizeExecutablePath(executable)
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, key)
	}
	if len(normalized) == 0 {
		return nil
	}
	h.unmanagedMu.Lock()
	if h.blockedUnmanagedExes == nil {
		h.blockedUnmanagedExes = make(map[string]int)
	}
	for _, key := range normalized {
		h.blockedUnmanagedExes[key]++
	}
	h.unmanagedMu.Unlock()
	return normalized
}

func (h *jobSplitHandler) releaseBlockedUnmanagedExecutables(executables []string) {
	if len(executables) == 0 {
		return
	}
	h.unmanagedMu.Lock()
	for _, executable := range executables {
		key := normalizeExecutablePath(executable)
		if key == "" {
			continue
		}
		count := h.blockedUnmanagedExes[key]
		if count <= 1 {
			delete(h.blockedUnmanagedExes, key)
			continue
		}
		h.blockedUnmanagedExes[key] = count - 1
	}
	empty := len(h.blockedUnmanagedExes) == 0
	if empty {
		clear(h.pidExeCache)
	}
	h.unmanagedMu.Unlock()
	if empty {
		h.blockedLogMu.Lock()
		clear(h.blockedLoggedPIDs)
		h.blockedLogMu.Unlock()
	}
}

func (h *jobSplitHandler) incrementBlockedUnmanagedExe(executablePath string) (string, bool) {
	normalized := h.retainBlockedUnmanagedExecutables([]string{executablePath})
	if len(normalized) == 0 {
		return "", false
	}
	return normalized[0], true
}

func (h *jobSplitHandler) decrementBlockedUnmanagedExe(executablePath string) {
	h.releaseBlockedUnmanagedExecutables([]string{executablePath})
}

func (h *jobSplitHandler) cachedProcessExecutablePath(pid uint32) (string, bool) {
	now := time.Now()
	h.unmanagedMu.RLock()
	entry, ok := h.pidExeCache[pid]
	h.unmanagedMu.RUnlock()
	if ok {
		if entry.path != "" && now.Sub(entry.fetchedAt) >= 0 && now.Sub(entry.fetchedAt) < pidExeCacheTTL {
			return entry.path, true
		}
		h.unmanagedMu.Lock()
		if cached, exists := h.pidExeCache[pid]; exists && cached == entry {
			delete(h.pidExeCache, pid)
		}
		h.unmanagedMu.Unlock()
	}
	executablePath, ok := queryProcessExecutablePath(pid)
	if !ok {
		return "", false
	}
	h.unmanagedMu.Lock()
	if h.pidExeCache == nil {
		h.pidExeCache = make(map[uint32]pidExeCacheEntry)
	}
	if len(h.pidExeCache) >= pidExeCacheMaxEntries {
		for cachedPID, cached := range h.pidExeCache {
			if now.Sub(cached.fetchedAt) >= pidExeCacheTTL {
				delete(h.pidExeCache, cachedPID)
			}
		}
		if len(h.pidExeCache) >= pidExeCacheMaxEntries {
			clear(h.pidExeCache)
		}
	}
	h.pidExeCache[pid] = pidExeCacheEntry{path: executablePath, fetchedAt: now}
	h.unmanagedMu.Unlock()
	return executablePath, true
}

func (h *jobSplitHandler) isBlockedUnmanagedPID(pid uint32) bool {
	if pid == 0 {
		return false
	}
	h.unmanagedMu.RLock()
	if len(h.blockedUnmanagedExes) == 0 {
		h.unmanagedMu.RUnlock()
		return false
	}
	h.unmanagedMu.RUnlock()
	executablePath, ok := h.cachedProcessExecutablePath(pid)
	if !ok {
		return false
	}
	h.unmanagedMu.RLock()
	_, blocked := h.blockedUnmanagedExes[executablePath]
	h.unmanagedMu.RUnlock()
	return blocked
}

func (h *jobSplitHandler) logBlockedUnmanagedPID(pid uint32) {
	if pid == 0 {
		return
	}
	h.blockedLogMu.Lock()
	if h.blockedLoggedPIDs == nil {
		h.blockedLoggedPIDs = make(map[uint32]struct{})
	}
	if _, ok := h.blockedLoggedPIDs[pid]; ok {
		h.blockedLogMu.Unlock()
		return
	}
	if len(h.blockedLoggedPIDs) >= pidExeCacheMaxEntries {
		clear(h.blockedLoggedPIDs)
	}
	h.blockedLoggedPIDs[pid] = struct{}{}
	h.blockedLogMu.Unlock()
	log.Printf("envara-wintun: dropped traffic from unmanaged process pid=%d matching an attached application", pid)
}

func resetBlockedTCPConn(conn net.Conn) {
	if conn == nil {
		return
	}
	if setter, ok := conn.(interface{ SetLinger(seconds int) error }); ok {
		_ = setter.SetLinger(0)
	}
}

func (h *jobSplitHandler) addSession(sessionID string, job windows.Handle, route socksRoute, executablePaths ...string) error {
	if !validSessionID(sessionID) || job == 0 || !route.valid() {
		return errors.New("invalid session id, job or route")
	}
	blockedCandidates := h.collectSessionBlockedExecutableCandidates(job, executablePaths)
	h.routeMu.Lock()
	defer h.routeMu.Unlock()
	if _, exists := h.sessions[sessionID]; exists {
		return errors.New("session already exists")
	}
	if err := h.jobs.add(sessionID, job); err != nil {
		return err
	}
	blockedExes := h.retainBlockedUnmanagedExecutables(blockedCandidates)
	h.sessions[sessionID] = sessionPolicy{route: route, blockedExes: blockedExes}
	h.startPrune()
	return nil
}

func (h *jobSplitHandler) hasSession(sessionID string) bool {
	h.routeMu.RLock()
	_, ok := h.sessions[sessionID]
	h.routeMu.RUnlock()
	return ok
}

func (h *jobSplitHandler) blockSession(sessionID string) error {
	h.routeMu.Lock()
	defer h.routeMu.Unlock()
	policy, ok := h.sessions[sessionID]
	if !ok {
		return errors.New("session not found")
	}
	policy.blocked = true
	h.sessions[sessionID] = policy
	return nil
}

// attachPIDToSession joins a helper process (such as a short-lived protocol
// callback relay) to an existing, unblocked session's Job Object so the helper
// shares that session's routing and process-family cleanup.
func (h *jobSplitHandler) attachPIDToSession(sessionID string, pid uint32, creationTime uint64) error {
	h.routeMu.RLock()
	policy, ok := h.sessions[sessionID]
	h.routeMu.RUnlock()
	if !ok {
		return errors.New("session not found")
	}
	if policy.blocked {
		return errors.New("session is blocked")
	}
	return h.jobs.attachPID(sessionID, pid, creationTime)
}

// stopSession blocks outbound traffic first, then terminates and closes the
// session Job Object and forgets the route. It is idempotent so a repeated
// cleanup after a route-conflict sweep still reports a clean result.
func (h *jobSplitHandler) stopSession(sessionID string) bool {
	h.routeMu.Lock()
	var blockedExes []string
	if policy, ok := h.sessions[sessionID]; ok {
		policy.blocked = true
		h.sessions[sessionID] = policy
		blockedExes = policy.blockedExes
	}
	delete(h.sessions, sessionID)
	h.routeMu.Unlock()
	h.jobs.terminate(sessionID)
	h.releaseBlockedUnmanagedExecutables(blockedExes)
	return true
}

func (h *jobSplitHandler) removeSession(sessionID string) {
	h.stopSession(sessionID)
}

func (h *jobSplitHandler) activeSessionCount() int {
	h.routeMu.RLock()
	n := len(h.sessions)
	h.routeMu.RUnlock()
	return n
}

func (h *jobSplitHandler) sessionStatuses() []sessionStatus {
	h.routeMu.RLock()
	out := make([]sessionStatus, 0, len(h.sessions))
	for id, policy := range h.sessions {
		out = append(out, sessionStatus{SessionID: id, Blocked: policy.blocked})
	}
	h.routeMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	return out
}

// terminateAllSessionsWithIDs blocks every route and terminates the whole
// managed process family, returning the terminated session IDs for WFP cleanup.
func (h *jobSplitHandler) terminateAllSessionsWithIDs() ([]string, int) {
	h.routeMu.Lock()
	var blockedExes []string
	sessionIDs := make([]string, 0, len(h.sessions))
	for id, policy := range h.sessions {
		policy.blocked = true
		h.sessions[id] = policy
		blockedExes = append(blockedExes, policy.blockedExes...)
		sessionIDs = append(sessionIDs, id)
		delete(h.sessions, id)
	}
	h.routeMu.Unlock()
	h.stopPrune()
	terminated := h.jobs.terminateAll()
	h.releaseBlockedUnmanagedExecutables(blockedExes)
	sort.Strings(sessionIDs)
	return sessionIDs, terminated
}

func (h *jobSplitHandler) terminateAllSessions() int {
	_, terminated := h.terminateAllSessionsWithIDs()
	return terminated
}

func (h *jobSplitHandler) close() {
	h.stopPrune()
}

func (h *jobSplitHandler) matchPolicy(sessionID string) (sessionPolicy, bool) {
	h.routeMu.RLock()
	policy, ok := h.sessions[sessionID]
	h.routeMu.RUnlock()
	return policy, ok
}

func (h *jobSplitHandler) classify(network string, source, destination M.Socksaddr) (flowDecision, bool) {
	srcAP := normalizeAddrPort(source.AddrPort())
	dstAP := normalizeAddrPort(destination.AddrPort())
	pid, found := h.resolver.lookupPID(network, srcAP, dstAP)
	if !found {
		return flowDecision{}, false
	}
	// Never route our own daemon's sockets back through the TUN.
	if pid != 0 && pid == h.selfPID {
		return flowDecision{createdAt: time.Now(), managed: true, blocked: true, pid: pid}, true
	}
	sessionID, managed := h.jobs.isPIDInJobs(pid)
	if managed {
		policy, ok := h.matchPolicy(sessionID)
		if !ok {
			// The job disappeared between attribution and policy lookup: fail closed.
			return flowDecision{createdAt: time.Now(), managed: true, blocked: true, pid: pid}, true
		}
		return flowDecision{createdAt: time.Now(), managed: true, blocked: policy.blocked, sessionID: sessionID, route: policy.route, pid: pid}, true
	}
	return flowDecision{createdAt: time.Now(), managed: false, pid: pid}, true
}

func (h *jobSplitHandler) storeDecision(network string, source, destination M.Socksaddr, dec flowDecision) {
	key := flowKey{
		network: network,
		src:     normalizeAddrPort(source.AddrPort()),
		dst:     normalizeAddrPort(destination.AddrPort()),
	}
	now := time.Now()
	h.flowMu.Lock()
	if len(h.flows) >= flowHighWaterMark {
		h.pruneFlowsLocked(flowStaleAge, now)
		if len(h.flows) >= flowHighWaterMark {
			h.evictOldestFlowsLocked(flowLowWaterMark)
		}
	}
	h.flows[key] = dec
	h.flowMu.Unlock()
}

func (h *jobSplitHandler) pruneFlows(maxAge time.Duration) {
	h.flowMu.Lock()
	h.pruneFlowsLocked(maxAge, time.Now())
	h.flowMu.Unlock()
}

func (h *jobSplitHandler) pruneFlowsLocked(maxAge time.Duration, now time.Time) {
	cutoff := now.Add(-maxAge)
	for key, dec := range h.flows {
		if dec.createdAt.Before(cutoff) {
			delete(h.flows, key)
		}
	}
}

type agedFlow struct {
	key       flowKey
	createdAt time.Time
}

func (h *jobSplitHandler) evictOldestFlowsLocked(target int) {
	if target < 0 {
		target = 0
	}
	if len(h.flows) <= target {
		return
	}
	entries := make([]agedFlow, 0, len(h.flows))
	for key, dec := range h.flows {
		entries = append(entries, agedFlow{key: key, createdAt: dec.createdAt})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].createdAt.Before(entries[j].createdAt)
	})
	remove := len(entries) - target
	for i := 0; i < remove; i++ {
		delete(h.flows, entries[i].key)
	}
}

func (h *jobSplitHandler) startPrune() {
	h.pruneMu.Lock()
	defer h.pruneMu.Unlock()
	if h.pruneStop != nil {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	h.pruneStop = stop
	h.pruneDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(flowPruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				h.pruneFlows(flowStaleAge)
			}
		}
	}()
}

func (h *jobSplitHandler) stopPrune() {
	h.pruneMu.Lock()
	defer h.pruneMu.Unlock()
	if h.pruneStop == nil {
		return
	}
	close(h.pruneStop)
	<-h.pruneDone
	h.pruneStop = nil
	h.pruneDone = nil
}

func (h *jobSplitHandler) takeDecision(network string, source, destination M.Socksaddr) (flowDecision, bool) {
	key := flowKey{
		network: network,
		src:     normalizeAddrPort(source.AddrPort()),
		dst:     normalizeAddrPort(destination.AddrPort()),
	}
	h.flowMu.Lock()
	dec, ok := h.flows[key]
	if ok {
		delete(h.flows, key)
	}
	h.flowMu.Unlock()
	return dec, ok
}

func (h *jobSplitHandler) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr) error {
	proto := N.NetworkName(network)
	dec, found := h.classify(proto, source, destination)
	if !found {
		return nil
	}
	if dec.managed {
		// Managed apps use IPv4 TCP over SOCKS5 only; block deny-only sessions,
		// UDP (QUIC/WebRTC) and IPv6.
		dstAP := normalizeAddrPort(destination.AddrPort())
		if dec.blocked || proto != "tcp" || dstAP.Addr().Is6() {
			return tun.ErrDrop
		}
	}
	if !dec.managed && dec.pid > 0 && h.isBlockedUnmanagedPID(dec.pid) {
		h.logBlockedUnmanagedPID(dec.pid)
		return tun.ErrDrop
	}
	h.storeDecision(proto, source, destination, dec)
	return nil
}

func (h *jobSplitHandler) directBindControl(network, address string, c syscall.RawConn) error {
	if h.monitor == nil {
		return errors.New("no active default interface monitor")
	}
	iface := h.monitor.DefaultInterface()
	if iface == nil {
		return errors.New("no active default interface")
	}
	return control.BindToInterface(h.finder, iface.Name, iface.Index)(network, address, c)
}

func (h *jobSplitHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var err error
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(err)
		}
	}()

	dec, ok := h.takeDecision("tcp", source, destination)
	if !ok {
		dec, ok = h.classify("tcp", source, destination)
		if !ok {
			dec = flowDecision{managed: false}
		}
	}

	if dec.managed {
		if dec.blocked {
			err = tun.ErrDrop
			return
		}
		err = h.handleManagedTCP(ctx, conn, destination, dec.route)
		return
	}
	if dec.pid > 0 && h.isBlockedUnmanagedPID(dec.pid) {
		h.logBlockedUnmanagedPID(dec.pid)
		resetBlockedTCPConn(conn)
		err = tun.ErrDrop
		return
	}
	err = h.handleDirectTCP(ctx, conn, destination)
}

// managedTCPDirectDecision reports whether a managed TCP connection should be
// dialed directly through the physical interface instead of the SOCKS5 proxy.
//
// When a domain name was sniffed, it takes precedence over the destination IP:
// a poisoned DNS answer can map a foreign domain (e.g. claude.ai) to a China
// IP, so China IP ranges must not force such a connection direct. Only host
// rules (China or custom domains) and explicit custom IP/CIDR whitelist entries
// may route a named host direct. China IP ranges apply only when no domain name
// is known.
func managedTCPDirectDecision(matcher *directRuleMatcher, dstIP netip.Addr, host string) bool {
	if matcher == nil || matcher.isStrictProxy() {
		return false
	}
	if host != "" {
		if _, err := netip.ParseAddr(host); err != nil {
			return matcher.matchHost(host) || matcher.matchCustomIP(dstIP)
		}
	}
	return matcher.matchIP(dstIP) || (host != "" && matcher.matchHost(host))
}

func dialSOCKS5(ctx context.Context, route socksRoute, target M.Socksaddr) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	proxyAddr := M.ParseSocksaddrHostPort(route.Host, route.Port)
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr.String())
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := socks.ClientHandshake5(conn, socks5.CommandConnect, target, route.Username, route.Password); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (h *jobSplitHandler) handleManagedTCP(ctx context.Context, conn net.Conn, destination M.Socksaddr, route socksRoute) error {
	dstAP := normalizeAddrPort(destination.AddrPort())
	if dstAP.Addr().Is6() {
		return tun.ErrDrop
	}
	destination = M.SocksaddrFromNetIP(dstAP)

	// Peek the initial payload (up to 4 KiB, short deadline) for TLS SNI or an
	// HTTP Host header before choosing the route. DNS answers can be poisoned
	// (e.g. GFW/ISP returning a China IP for a foreign domain), so the sniffed
	// hostname must be evaluated before the destination IP.
	var peeked []byte
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, readErr := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 {
		peeked = buf[:n]
	} else if readErr != nil {
		var netErr net.Error
		if !errors.As(readErr, &netErr) || !netErr.Timeout() {
			return readErr
		}
	}

	host := sniffHost(peeked)
	if managedTCPDirectDecision(h.direct, dstAP.Addr(), host) {
		return h.handleDirectTCPWithPeeked(ctx, conn, destination, peeked)
	}

	target := destination
	if host != "" {
		target = M.ParseSocksaddrHostPort(host, destination.Port)
	}

	// The upstream SOCKS5 listener is on loopback (127.0.0.1 / ::1), which is
	// excluded from the TUN routes.
	upstream, err := dialSOCKS5(ctx, route, target)
	if err != nil {
		return err
	}
	defer upstream.Close()

	if len(peeked) > 0 {
		if _, err := upstream.Write(peeked); err != nil {
			return err
		}
	}
	return spliceTCP(ctx, conn, upstream)
}

func (h *jobSplitHandler) handleDirectTCP(ctx context.Context, conn net.Conn, destination M.Socksaddr) error {
	return h.handleDirectTCPWithPeeked(ctx, conn, destination, nil)
}

func (h *jobSplitHandler) handleDirectTCPWithPeeked(ctx context.Context, conn net.Conn, destination M.Socksaddr, peeked []byte) error {
	dstAP := normalizeAddrPort(destination.AddrPort())
	network := "tcp4"
	if dstAP.Addr().Is6() {
		network = "tcp6"
	}
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   h.directBindControl,
	}
	upstream, err := dialer.DialContext(ctx, network, dstAP.String())
	if err != nil {
		return err
	}
	defer upstream.Close()
	if len(peeked) > 0 {
		if _, err := upstream.Write(peeked); err != nil {
			return err
		}
	}
	return spliceTCP(ctx, conn, upstream)
}

func (h *jobSplitHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var err error
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(err)
		}
	}()

	dec, ok := h.takeDecision("udp", source, destination)
	if !ok {
		dec, ok = h.classify("udp", source, destination)
		if !ok {
			dec = flowDecision{managed: false}
		}
	}
	if dec.managed {
		err = tun.ErrDrop
		return
	}
	if dec.pid > 0 && h.isBlockedUnmanagedPID(dec.pid) {
		h.logBlockedUnmanagedPID(dec.pid)
		err = tun.ErrDrop
		return
	}

	dstAP := normalizeAddrPort(destination.AddrPort())
	network := "udp4"
	if dstAP.Addr().Is6() {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: h.directBindControl}
	pc, err := lc.ListenPacket(ctx, network, "")
	if err != nil {
		return
	}
	defer pc.Close()
	err = bufio.CopyPacketConn(ctx, conn, bufio.NewPacketConn(pc))
}

type idleTimeoutConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleTimeoutConn) Read(p []byte) (int, error) {
	if c.timeout > 0 {
		if err := c.Conn.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

func (c *idleTimeoutConn) Write(p []byte) (int, error) {
	if c.timeout > 0 {
		if err := c.Conn.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

func spliceTCP(ctx context.Context, a, b net.Conn) error {
	return spliceTCPWithTimeouts(ctx, a, b, tcpIdleTimeout, tcpDrainTimeout)
}

func spliceTCPWithTimeouts(ctx context.Context, a, b net.Conn, idleTimeout, drainTimeout time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	wrappedA := &idleTimeoutConn{Conn: a, timeout: idleTimeout}
	wrappedB := &idleTimeoutConn{Conn: b, timeout: idleTimeout}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}
	defer closeBoth()

	errCh := make(chan error, 2)
	var copyWG sync.WaitGroup
	copyWG.Add(2)
	copyHalf := func(dst, src net.Conn, wrappedDst, wrappedSrc *idleTimeoutConn) {
		defer copyWG.Done()
		_, err := io.Copy(wrappedDst, wrappedSrc)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		errCh <- err
	}
	go copyHalf(b, a, wrappedB, wrappedA)
	go copyHalf(a, b, wrappedA, wrappedB)

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			closeBoth()
		case <-stopWatch:
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
	}()

	firstErr := <-errCh
	if ctx.Err() != nil {
		closeBoth()
		<-errCh
		copyWG.Wait()
		return ctx.Err()
	}

	// Once either direction finishes, allow only a short drain window for the
	// other direction. Force-close both sockets if it does not finish in time.
	drainAt := time.Now().Add(drainTimeout)
	_ = a.SetDeadline(drainAt)
	_ = b.SetDeadline(drainAt)

	var secondErr error
	if drainTimeout > 0 {
		timer := time.NewTimer(drainTimeout)
		select {
		case secondErr = <-errCh:
			timer.Stop()
		case <-timer.C:
			closeBoth()
			secondErr = <-errCh
		case <-ctx.Done():
			timer.Stop()
			closeBoth()
			secondErr = <-errCh
		}
	} else {
		select {
		case secondErr = <-errCh:
		case <-ctx.Done():
			closeBoth()
			secondErr = <-errCh
		}
	}
	copyWG.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if firstErr != nil {
		return firstErr
	}
	return secondErr
}

type stdDialer struct {
	dialer *net.Dialer
}

func (d *stdDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, destination.String())
}

func (d *stdDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("udp socks unsupported")
}
