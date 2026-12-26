//go:build darwin

package main

import (
	"context"
	"errors"
	"io"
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
)

const (
	minManagedGID = 7100
	maxManagedGID = 7999

	flowHardCap       = 4096
	flowSoftCap       = 3072
	flowEntryMaxAge   = 15 * time.Second
	flowPruneInterval = 30 * time.Second

	tcpIdleTimeout          = 10 * time.Minute
	tcpHalfCloseDrainWindow = 5 * time.Second
	tcpCopyBufferSize       = 32 * 1024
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

type flowKey struct {
	network string
	src     netip.AddrPort
	dst     netip.AddrPort
}

type gidPolicy struct {
	blocked bool
	route   socksRoute
}

type flowDecision struct {
	createdAt time.Time
	managed   bool
	blocked   bool
	route     socksRoute
}

type gidSplitHandler struct {
	selfPID  uint32
	resolver *darwinGIDResolver
	finder   control.InterfaceFinder
	monitor  tun.DefaultInterfaceMonitor

	routeMu sync.RWMutex
	routes  map[uint32]gidPolicy

	directRules *directRuleMatcher

	flowMu    sync.Mutex
	flows     map[flowKey]flowDecision
	lastPrune time.Time
}

func newGIDSplitHandler(finder control.InterfaceFinder, monitor tun.DefaultInterfaceMonitor) *gidSplitHandler {
	return &gidSplitHandler{
		selfPID:     uint32(os.Getpid()),
		resolver:    newDarwinGIDResolver(),
		finder:      finder,
		monitor:     monitor,
		routes:      make(map[uint32]gidPolicy),
		directRules: newDirectRuleMatcher(),
		flows:       make(map[flowKey]flowDecision),
		lastPrune:   time.Now(),
	}
}

func (h *gidSplitHandler) setDirectRules(cfg directRulesConfig) error {
	return h.directRules.update(cfg)
}

func (h *gidSplitHandler) addGID(gid uint32, route socksRoute) error {
	if gid < minManagedGID || gid > maxManagedGID || !route.valid() {
		return errors.New("invalid gid or route")
	}
	h.routeMu.Lock()
	h.routes[gid] = gidPolicy{blocked: false, route: route}
	h.routeMu.Unlock()
	return nil
}

func (h *gidSplitHandler) blockGID(gid uint32) error {
	if gid < minManagedGID || gid > maxManagedGID {
		return errors.New("invalid gid")
	}
	h.routeMu.Lock()
	h.routes[gid] = gidPolicy{blocked: true}
	h.routeMu.Unlock()
	return nil
}

func (h *gidSplitHandler) removeGID(gid uint32) {
	h.routeMu.Lock()
	delete(h.routes, gid)
	h.routeMu.Unlock()
}

func (h *gidSplitHandler) activeGIDCount() int {
	h.routeMu.RLock()
	n := len(h.routes)
	h.routeMu.RUnlock()
	return n
}

func (h *gidSplitHandler) matchManagedPolicy(gids []uint32) (gidPolicy, bool) {
	h.routeMu.RLock()
	defer h.routeMu.RUnlock()
	for _, g := range gids {
		if pol, ok := h.routes[g]; ok {
			return pol, true
		}
	}
	return gidPolicy{}, false
}

func (h *gidSplitHandler) classify(network string, source, destination M.Socksaddr) (flowDecision, bool) {
	srcAP := normalizeAddrPort(source.AddrPort())
	dstAP := normalizeAddrPort(destination.AddrPort())
	gids, pid, found := h.resolver.resolveSocketGIDs(network, srcAP, dstAP)
	if !found {
		return flowDecision{}, false
	}
	// Never route our own process's sockets back through the TUN.
	if pid != 0 && pid == h.selfPID {
		return flowDecision{createdAt: time.Now(), managed: true, blocked: true}, true
	}
	if pol, managed := h.matchManagedPolicy(gids); managed {
		return flowDecision{createdAt: time.Now(), managed: true, blocked: pol.blocked, route: pol.route}, true
	}
	return flowDecision{createdAt: time.Now(), managed: false}, true
}

func (h *gidSplitHandler) storeDecision(network string, source, destination M.Socksaddr, dec flowDecision) {
	key := flowKey{
		network: network,
		src:     normalizeAddrPort(source.AddrPort()),
		dst:     normalizeAddrPort(destination.AddrPort()),
	}
	now := time.Now()
	if dec.createdAt.IsZero() {
		dec.createdAt = now
	}
	h.flowMu.Lock()
	h.maybePruneFlowsLocked(now)
	if len(h.flows) >= flowHardCap {
		h.pruneFlowsBeforeLocked(now.Add(-flowEntryMaxAge))
		if len(h.flows) >= flowHardCap {
			h.evictOldestFlowsLocked(flowSoftCap)
		}
	}
	h.flows[key] = dec
	h.flowMu.Unlock()
}

func (h *gidSplitHandler) takeDecision(network string, source, destination M.Socksaddr) (flowDecision, bool) {
	key := flowKey{
		network: network,
		src:     normalizeAddrPort(source.AddrPort()),
		dst:     normalizeAddrPort(destination.AddrPort()),
	}
	now := time.Now()
	h.flowMu.Lock()
	h.maybePruneFlowsLocked(now)
	dec, ok := h.flows[key]
	if ok {
		delete(h.flows, key)
	}
	h.flowMu.Unlock()
	return dec, ok
}

// pruneFlows deletes flow decisions older than maxAge. Since main.go never
// calls a Close method on the handler, the janitor runs lazily from
// storeDecision/takeDecision at most once per flowPruneInterval instead of
// owning a background goroutine.
func (h *gidSplitHandler) pruneFlows(maxAge time.Duration) {
	now := time.Now()
	cutoff := now.Add(-maxAge)
	h.flowMu.Lock()
	h.pruneFlowsBeforeLocked(cutoff)
	h.lastPrune = now
	h.flowMu.Unlock()
}

func (h *gidSplitHandler) pruneFlowsBeforeLocked(cutoff time.Time) {
	for k, v := range h.flows {
		if v.createdAt.Before(cutoff) {
			delete(h.flows, k)
		}
	}
}

func (h *gidSplitHandler) maybePruneFlowsLocked(now time.Time) {
	if !h.lastPrune.IsZero() && now.Sub(h.lastPrune) <= flowPruneInterval {
		return
	}
	h.pruneFlowsBeforeLocked(now.Add(-flowEntryMaxAge))
	h.lastPrune = now
}

// evictOldestFlowsLocked drops the oldest decisions until the map holds at
// most target entries.
func (h *gidSplitHandler) evictOldestFlowsLocked(target int) {
	excess := len(h.flows) - target
	if excess <= 0 {
		return
	}
	type flowEntry struct {
		key       flowKey
		createdAt time.Time
	}
	entries := make([]flowEntry, 0, len(h.flows))
	for k, v := range h.flows {
		entries = append(entries, flowEntry{key: k, createdAt: v.createdAt})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].createdAt.Before(entries[j].createdAt)
	})
	for i := 0; i < excess; i++ {
		delete(h.flows, entries[i].key)
	}
}

func (h *gidSplitHandler) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr) error {
	proto := N.NetworkName(network)
	dec, found := h.classify(proto, source, destination)
	if !found {
		// Fail closed: if we cannot identify the owning socket in a live pcblist
		// snapshot while managed GIDs are active, drop rather than risk a leak.
		if h.activeGIDCount() > 0 {
			return tun.ErrDrop
		}
		return nil
	}
	if dec.managed {
		// Managed apps use IPv4 TCP over SOCKS5 only; block deny-only GIDs, UDP (QUIC/WebRTC), and IPv6.
		dstAP := normalizeAddrPort(destination.AddrPort())
		if dec.blocked || proto != "tcp" || dstAP.Addr().Is6() {
			return tun.ErrDrop
		}
	}
	h.storeDecision(proto, source, destination, dec)
	return nil
}

func (h *gidSplitHandler) directBindControl(network, address string, c syscall.RawConn) error {
	iface := h.monitor.DefaultInterface()
	if iface == nil {
		return errors.New("no active default interface")
	}
	return control.BindToInterface(h.finder, iface.Name, iface.Index)(network, address, c)
}

func (h *gidSplitHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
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
			if h.activeGIDCount() > 0 {
				err = tun.ErrDrop
				return
			}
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

func (h *gidSplitHandler) handleManagedTCP(ctx context.Context, conn net.Conn, destination M.Socksaddr, route socksRoute) error {
	dstAP := normalizeAddrPort(destination.AddrPort())
	if dstAP.Addr().Is6() {
		return tun.ErrDrop
	}
	destination = M.SocksaddrFromNetIP(dstAP)

	// Peek initial payload (up to 4 KiB, short deadline) for TLS SNI / HTTP Host
	// before choosing the route. DNS answers can be poisoned (e.g. GFW/ISP
	// returning a China IP for a foreign domain), so the sniffed hostname must
	// be evaluated before the destination IP.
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
	if managedTCPDirectDecision(h.directRules, dstAP.Addr(), host) {
		return h.handleDirectTCPWithPeeked(ctx, conn, destination, peeked)
	}

	target := destination
	if host != "" {
		target = M.ParseSocksaddrHostPort(host, destination.Port)
	}

	// Upstream SOCKS5 listener is on loopback (127.0.0.1 / ::1), excluded from utun.
	socksAddr := M.ParseSocksaddrHostPort(route.Host, route.Port)
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	client := socks.NewClient(&stdDialer{dialer: dialer}, socksAddr, socks.Version5, route.Username, route.Password)
	upstream, err := client.DialContext(ctx, "tcp", target)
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

func (h *gidSplitHandler) handleDirectTCP(ctx context.Context, conn net.Conn, destination M.Socksaddr) error {
	return h.handleDirectTCPWithPeeked(ctx, conn, destination, nil)
}

func (h *gidSplitHandler) handleDirectTCPWithPeeked(ctx context.Context, conn net.Conn, destination M.Socksaddr, peeked []byte) error {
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

func (h *gidSplitHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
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
			if h.activeGIDCount() > 0 {
				err = tun.ErrDrop
				return
			}
			dec = flowDecision{managed: false}
		}
	}
	if dec.managed {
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

func spliceTCP(ctx context.Context, a, b net.Conn) error {
	return spliceTCPWithTimeouts(ctx, a, b, tcpIdleTimeout, tcpHalfCloseDrainWindow)
}

// spliceTCPWithTimeouts relays bytes in both directions until both sides
// finish, the idle timeout fires, the half-close drain window expires, or ctx
// is canceled. Both connections are closed before returning so no copy
// goroutine or socket survives the call.
func spliceTCPWithTimeouts(ctx context.Context, a, b net.Conn, idleTimeout, halfCloseDrain time.Duration) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stopCancel()

	errCh := make(chan error, 2)
	copyHalf := func(dst, src net.Conn) {
		err := copyConnWithIdleTimeout(dst, src, idleTimeout)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		errCh <- err
	}
	go copyHalf(a, b)
	go copyHalf(b, a)

	firstErr := <-errCh
	if firstErr != nil {
		// A hard failure (idle timeout, reset, write error) means the peer is
		// dead or done; abort the reverse direction and wait for its goroutine.
		_ = a.Close()
		_ = b.Close()
		<-errCh
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return firstErr
	}

	// One side closed its write half cleanly. Give the reverse direction a
	// short drain window, then force both sockets closed so a half-closed or
	// dead peer cannot pin a goroutine and socket indefinitely.
	timer := time.NewTimer(halfCloseDrain)
	var secondErr error
	select {
	case secondErr = <-errCh:
		timer.Stop()
	case <-timer.C:
		_ = a.Close()
		_ = b.Close()
		secondErr = <-errCh
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return secondErr
}

func copyConnWithIdleTimeout(dst, src net.Conn, idleTimeout time.Duration) error {
	buf := make([]byte, tcpCopyBufferSize)
	for {
		if idleTimeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if idleTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
			}
			nw, werr := dst.Write(buf[:nr])
			if werr != nil {
				return werr
			}
			if nw != nr {
				return io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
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
