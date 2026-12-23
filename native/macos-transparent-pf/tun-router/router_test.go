//go:build darwin

package main

import (
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestResolveOwnTCPSocketGID(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
		}
	}()

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	src := netip.MustParseAddrPort(conn.LocalAddr().String())
	dst := netip.MustParseAddrPort(conn.RemoteAddr().String())

	r := newDarwinGIDResolver()
	gids, pid, ok := r.resolveSocketGIDs("tcp", src, dst)
	if !ok {
		t.Fatalf("expected to resolve local TCP socket %s -> %s", src, dst)
	}
	wantPID := uint32(os.Getpid())
	if pid != wantPID {
		t.Fatalf("pid mismatch: got %d, want %d", pid, wantPID)
	}
	wantGID := uint32(os.Getgid())
	foundGID := false
	for _, g := range gids {
		if g == wantGID {
			foundGID = true
			break
		}
	}
	if !foundGID {
		t.Fatalf("gid %d not found in resolved gids %v", wantGID, gids)
	}
	_ = conn.Close()
	<-done
}

func TestResolveOwnUDPSocketGID(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	src := netip.MustParseAddrPort(pc.LocalAddr().String())
	dst := netip.MustParseAddrPort("1.1.1.1:53")
	r := newDarwinGIDResolver()
	gids, pid, ok := r.resolveSocketGIDs("udp", src, dst)
	if !ok {
		t.Fatalf("expected to resolve local UDP socket %s", src)
	}
	if pid != uint32(os.Getpid()) {
		t.Fatalf("pid mismatch: got %d, want %d", pid, os.Getpid())
	}
	wantGID := uint32(os.Getgid())
	found := false
	for _, g := range gids {
		if g == wantGID {
			found = true
		}
	}
	if !found {
		t.Fatalf("gid %d not found in %v", wantGID, gids)
	}
}

func TestSniffTLSSNIAndHTTPHost(t *testing.T) {
	// Generate a real TLS ClientHello using crypto/tls over net.Pipe.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "api.anthropic.com", InsecureSkipVerify: true})
		_ = tc.Handshake()
	}()

	buf := make([]byte, 4096)
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatalf("read client hello: %v", err)
	}
	if got := sniffHost(buf[:n]); got != "api.anthropic.com" {
		t.Fatalf("sniffHost(TLS) = %q, want api.anthropic.com", got)
	}

	httpReq := []byte("GET /v1/messages HTTP/1.1\r\nHost: claude.ai:443\r\nUser-Agent: test\r\n\r\n")
	if got := sniffHost(httpReq); got != "claude.ai" {
		t.Fatalf("sniffHost(HTTP) = %q, want claude.ai", got)
	}

	ipHost := []byte("GET / HTTP/1.1\r\nHost: 1.1.1.1:80\r\n\r\n")
	if got := sniffHost(ipHost); got != "" {
		t.Fatalf("sniffHost(IP Host) = %q, want empty", got)
	}
}

func TestManagedRouteValidationAndMatching(t *testing.T) {
	h := newGIDSplitHandler(nil, nil)
	if err := h.addGID(20, socksRoute{Host: "127.0.0.1", Port: 1080, Username: "u", Password: "p"}); err == nil {
		t.Fatal("expected non-managed gid 20 to be rejected")
	}
	if err := h.addGID(7100, socksRoute{Host: "192.168.1.1", Port: 1080, Username: "u", Password: "p"}); err == nil {
		t.Fatal("expected non-loopback proxy host to be rejected")
	}
	r := socksRoute{Host: "127.0.0.1", Port: 10808, Username: "envara", Password: "secret"}
	if err := h.addGID(7100, r); err != nil {
		t.Fatalf("addGID failed: %v", err)
	}
	pol, ok := h.matchManagedPolicy([]uint32{20, 7100})
	if !ok || pol.blocked || pol.route != r {
		t.Fatalf("matchManagedPolicy failed: got=%+v ok=%v", pol, ok)
	}
	if err := h.blockGID(7100); err != nil {
		t.Fatalf("blockGID failed: %v", err)
	}
	pol, ok = h.matchManagedPolicy([]uint32{7100})
	if !ok || !pol.blocked {
		t.Fatalf("expected gid 7100 to be blocked, got=%+v ok=%v", pol, ok)
	}
	h.removeGID(7100)
	if _, ok := h.matchManagedPolicy([]uint32{7100}); ok {
		t.Fatal("expected gid 7100 to be removed")
	}
}

func TestCompetingTunPrefixClassification(t *testing.T) {
	shouldConflict := []string{
		"0.0.0.0/0",
		"0.0.0.0/1",
		"128.0.0.0/1",
		"1.0.0.0/8",
		"198.18.0.0/15",
		"198.18.0.0/16",
	}
	for _, s := range shouldConflict {
		if !isCompetingPublicIPv4Prefix(netip.MustParsePrefix(s)) {
			t.Fatalf("expected %s to be flagged as competing public route", s)
		}
	}
	shouldAllow := []string{
		"10.0.0.0/8",
		"10.254.1.1/32",
		"172.16.0.0/12",
		"172.27.0.0/16",
		"192.168.0.0/16",
		"192.168.201.0/24",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"1.1.1.1/32",
	}
	for _, s := range shouldAllow {
		if isCompetingPublicIPv4Prefix(netip.MustParsePrefix(s)) {
			t.Fatalf("expected %s NOT to be flagged as competing global TUN route", s)
		}
	}
	if !isTunnelInterfaceName("utun9") || !isTunnelInterfaceName("ppp0") || isTunnelInterfaceName("en0") || isTunnelInterfaceName("feth2731") {
		t.Fatal("unexpected tunnel interface classification")
	}
}
