//go:build darwin

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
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

	flowMu sync.Mutex
	flows  map[flowKey]flowDecision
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
	h.flowMu.Lock()
	if len(h.flows) > 4096 {
		cutoff := time.Now().Add(-15 * time.Second)
		for k, v := range h.flows {
			if v.createdAt.Before(cutoff) {
				delete(h.flows, k)
			}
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
	h.flowMu.Lock()
	dec, ok := h.flows[key]
	if ok {
		delete(h.flows, key)
	}
	h.flowMu.Unlock()
	return dec, ok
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
	return spliceTCP(conn, upstream)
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
	return spliceTCP(conn, upstream)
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

func spliceTCP(a, b net.Conn) error {
	errCh := make(chan error, 2)
	copyHalf := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		errCh <- err
	}
	go copyHalf(b, a)
	go copyHalf(a, b)
	err1 := <-errCh
	err2 := <-errCh
	if err1 != nil {
		return err1
	}
	return err2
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
