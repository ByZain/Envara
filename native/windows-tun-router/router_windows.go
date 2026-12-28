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
	"sort"
	"sync"
	"syscall"
	"time"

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
	blocked bool
	route   socksRoute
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

	unresolvedLogInterval = 30 * time.Second
)

type pidFamilyMarkCacheEntry struct {
	marked    bool
	fetchedAt time.Time
}

// jobSplitHandler implements tun.HandlerEx. Traffic whose owning PID belongs to
// a registered Job Object is a managed session and is either proxied over the
// session's loopback SOCKS5 route (IPv4 TCP only) or dropped fail-closed.
// A process outside every registered Job Object is dropped fail-closed when
// its token still carries the inherited family marker. A flow whose owner cannot
// be established is dropped as well: a failed lookup never means "direct". Only
// a process positively identified as an ordinary host process is dialed
// directly through the physical default interface.
type jobSplitHandler struct {
	selfPID  uint32
	resolver *windowsProcessResolver
	jobs     *windowsJobManager
	direct   *directRuleMatcher
	finder   control.InterfaceFinder
	monitor  tun.DefaultInterfaceMonitor

	routeMu  sync.RWMutex
	sessions map[string]sessionPolicy

	unmanagedMu        sync.RWMutex
	pidFamilyMarkCache map[uint32]pidFamilyMarkCacheEntry

	blockedLogMu       sync.Mutex
	blockedLoggedPIDs  map[uint32]struct{}
	unresolvedLoggedAt time.Time
	unresolvedDropped  uint64

	familyMarked func(pid uint32) (bool, error)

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

		pidFamilyMarkCache: make(map[uint32]pidFamilyMarkCacheEntry),
		blockedLoggedPIDs:  make(map[uint32]struct{}),
		familyMarked:       processIsFamilyMarked,
	}
	handler.startPrune()
	return handler
}

func (h *jobSplitHandler) cachedProcessFamilyMarked(pid uint32) (bool, error) {
	now := time.Now()
	h.unmanagedMu.RLock()
	entry, ok := h.pidFamilyMarkCache[pid]
	h.unmanagedMu.RUnlock()
	if ok {
		if now.Sub(entry.fetchedAt) >= 0 && now.Sub(entry.fetchedAt) < pidExeCacheTTL {
			return entry.marked, nil
		}
		h.unmanagedMu.Lock()
		if cached, exists := h.pidFamilyMarkCache[pid]; exists && cached == entry {
			delete(h.pidFamilyMarkCache, pid)
		}
		h.unmanagedMu.Unlock()
	}
	marked, err := h.familyMarked(pid)
	if err != nil {
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return false, err
		}
		// Protected host services and anti-cheat processes refuse token
		// queries even to an administrator. The caller has already ruled out
		// membership in every managed Job Object without needing this token,
		// so keep them on the host network.
		marked = false
	}
	h.unmanagedMu.Lock()
	if h.pidFamilyMarkCache == nil {
		h.pidFamilyMarkCache = make(map[uint32]pidFamilyMarkCacheEntry)
	}
	if len(h.pidFamilyMarkCache) >= pidExeCacheMaxEntries {
		for cachedPID, cached := range h.pidFamilyMarkCache {
			if now.Sub(cached.fetchedAt) >= pidExeCacheTTL {
				delete(h.pidFamilyMarkCache, cachedPID)
			}
		}
		if len(h.pidFamilyMarkCache) >= pidExeCacheMaxEntries {
			clear(h.pidFamilyMarkCache)
		}
	}
	h.pidFamilyMarkCache[pid] = pidFamilyMarkCacheEntry{marked: marked, fetchedAt: now}
	h.unmanagedMu.Unlock()
	return marked, nil
}

// isBlockedUnmanagedPID decides whether a flow classified as unmanaged must be
// dropped. It blocks a process that escaped every managed Job Object while still
// carrying the inherited family marker, a process that joined a managed Job
// after classification, and a process whose status can no longer be verified.
// Ordinary host processes without the marker are never affected.
func (h *jobSplitHandler) isBlockedUnmanagedPID(network string, pid uint32) bool {
	_, managed, err := h.jobs.sessionForPID(pid)
	if err != nil {
		h.logUnresolvedFlow(network, err)
		return true
	}
	if managed {
		return true
	}
	marked, err := h.cachedProcessFamilyMarked(pid)
	if err != nil {
		h.logUnresolvedFlow(network, err)
		return true
	}
	if marked {
		h.logBlockedUnmanagedPID(pid)
	}
	return marked
}

// logUnresolvedFlow records dropped flows without a verifiable owner, at most
// once per interval and without the destination.
func (h *jobSplitHandler) logUnresolvedFlow(network string, reason error) {
	now := time.Now()
	h.blockedLogMu.Lock()
	h.unresolvedDropped++
	if !h.unresolvedLoggedAt.IsZero() && now.Sub(h.unresolvedLoggedAt) < unresolvedLogInterval {
		h.blockedLogMu.Unlock()
		return
	}
	dropped := h.unresolvedDropped
	h.unresolvedDropped = 0
	h.unresolvedLoggedAt = now
	h.blockedLogMu.Unlock()
	log.Printf("envara-wintun: dropped %d flow(s) without a verifiable owner, latest %s: %v", dropped, network, reason)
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
	log.Printf("envara-wintun: dropped traffic from unmanaged process pid=%d carrying a managed family marker", pid)
}

func resetBlockedTCPConn(conn net.Conn) {
	if conn == nil {
		return
	}
	if setter, ok := conn.(interface{ SetLinger(seconds int) error }); ok {
		_ = setter.SetLinger(0)
	}
}

func (h *jobSplitHandler) addSession(sessionID string, job windows.Handle, route socksRoute) error {
	if !validSessionID(sessionID) || job == 0 || !route.valid() {
		return errors.New("invalid session id, job or route")
	}
	h.routeMu.Lock()
	defer h.routeMu.Unlock()
	if _, exists := h.sessions[sessionID]; exists {
		return errors.New("session already exists")
	}
	if err := h.jobs.add(sessionID, job); err != nil {
		return err
	}
	h.sessions[sessionID] = sessionPolicy{route: route}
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
	if policy, ok := h.sessions[sessionID]; ok {
		policy.blocked = true
		h.sessions[sessionID] = policy
	}
	delete(h.sessions, sessionID)
	h.routeMu.Unlock()
	h.jobs.terminate(sessionID)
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
	sessionIDs := make([]string, 0, len(h.sessions))
	for id, policy := range h.sessions {
		policy.blocked = true
		h.sessions[id] = policy
		sessionIDs = append(sessionIDs, id)
		delete(h.sessions, id)
	}
	h.routeMu.Unlock()
	h.stopPrune()
	terminated := h.jobs.terminateAll()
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

// classify attributes a flow to its owning process. A flow that cannot be
// attributed yields a blocked decision; it is never treated as host traffic.
func (h *jobSplitHandler) classify(network string, source, destination M.Socksaddr) flowDecision {
	srcAP := normalizeAddrPort(source.AddrPort())
	dstAP := normalizeAddrPort(destination.AddrPort())
	pid, err := h.resolver.lookupPID(network, srcAP, dstAP)
	if err != nil {
		h.logUnresolvedFlow(network, err)
		return flowDecision{createdAt: time.Now(), managed: true, blocked: true}
	}
	// Never route our own daemon's sockets back through the TUN.
	if pid == h.selfPID {
		return flowDecision{createdAt: time.Now(), managed: true, blocked: true, pid: pid}
	}
	sessionID, managed, err := h.jobs.sessionForPID(pid)
	if err != nil {
		h.logUnresolvedFlow(network, err)
		return flowDecision{createdAt: time.Now(), managed: true, blocked: true, pid: pid}
	}
	if managed {
		policy, ok := h.matchPolicy(sessionID)
		if !ok {
			// The job disappeared between attribution and policy lookup: fail closed.
			return flowDecision{createdAt: time.Now(), managed: true, blocked: true, pid: pid}
		}
		return flowDecision{createdAt: time.Now(), managed: true, blocked: policy.blocked, sessionID: sessionID, route: policy.route, pid: pid}
	}
	return flowDecision{createdAt: time.Now(), managed: false, pid: pid}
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
	dec := h.classify(proto, source, destination)
	if dec.managed {
		// Managed apps use IPv4 TCP over SOCKS5 only; block deny-only sessions,
		// UDP (QUIC/WebRTC) and IPv6.
		dstAP := normalizeAddrPort(destination.AddrPort())
		if dec.blocked || proto != "tcp" || dstAP.Addr().Is6() {
			return tun.ErrDrop
		}
	}
	if !dec.managed && h.isBlockedUnmanagedPID(proto, dec.pid) {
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
		dec = h.classify("tcp", source, destination)
	}

	if dec.managed {
		if dec.blocked {
			err = tun.ErrDrop
			return
		}
		err = h.handleManagedTCP(ctx, conn, destination, dec.route)
		return
	}
	if h.isBlockedUnmanagedPID("tcp", dec.pid) {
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
		dec = h.classify("udp", source, destination)
	}
	if dec.managed {
		err = tun.ErrDrop
		return
	}
	if h.isBlockedUnmanagedPID("udp", dec.pid) {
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
