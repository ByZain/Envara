//go:build darwin

package main

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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

func TestDirectRuleMatcher(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "china-direct-rules.json")
	doc := map[string]any{
		"schema":    "envara.china-direct-rules",
		"version":   1,
		"enabled":   true,
		"ipv4Cidrs": []string{"114.114.114.0/24", "1.0.1.0/24", "1.0.2.0/23"},
		"domains":   []string{"cn", "qq.com", "baidu.com"},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(rulesPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	m := newDirectRuleMatcher()
	if err := m.update(directRulesConfig{
		ChinaEnabled:   true,
		ChinaRulesPath: rulesPath,
		CustomHosts:    []string{"git.internal.corp", "10.20.0.0/16"},
	}); err != nil {
		t.Fatal(err)
	}
	if !m.matchIP(netip.MustParseAddr("114.114.114.114")) || !m.matchIP(netip.MustParseAddr("1.0.3.200")) {
		t.Fatal("expected China IPv4 to match direct")
	}
	if !m.matchIP(netip.MustParseAddr("10.20.1.5")) {
		t.Fatal("expected custom CIDR to match direct")
	}
	if m.matchIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("expected 1.1.1.1 to route via proxy")
	}
	if !m.matchHost("www.baidu.com") || !m.matchHost("sub.qq.com") || !m.matchHost("git.internal.corp") {
		t.Fatal("expected China and custom whitelist domains to match direct")
	}
	if m.matchHost("claude.ai") || m.matchHost("api.anthropic.com") {
		t.Fatal("expected Anthropic domains to route via proxy")
	}
}

func TestMatchCustomIPSeparatesCustomFromChinaRanges(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "china-direct-rules.json")
	doc := map[string]any{
		"schema":    "envara.china-direct-rules",
		"version":   1,
		"enabled":   true,
		"ipv4Cidrs": []string{"114.114.114.0/24", "1.0.1.0/24"},
		"domains":   []string{"cn", "baidu.com"},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(rulesPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	m := newDirectRuleMatcher()
	if err := m.update(directRulesConfig{
		ChinaEnabled:   true,
		ChinaRulesPath: rulesPath,
		CustomHosts:    []string{"10.20.0.0/16", "192.168.50.10"},
	}); err != nil {
		t.Fatal(err)
	}

	if !m.matchCustomIP(netip.MustParseAddr("10.20.1.5")) {
		t.Fatal("expected custom CIDR 10.20.1.5 to match custom whitelist")
	}
	if !m.matchCustomIP(netip.MustParseAddr("192.168.50.10")) {
		t.Fatal("expected custom IP 192.168.50.10 to match custom whitelist")
	}
	if m.matchCustomIP(netip.MustParseAddr("114.114.114.114")) {
		t.Fatal("expected China-only CIDR 114.114.114.114 to NOT match custom whitelist")
	}
	if m.matchCustomIP(netip.MustParseAddr("1.0.1.5")) {
		t.Fatal("expected China-only CIDR 1.0.1.5 to NOT match custom whitelist")
	}
	if m.matchCustomIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("expected unrelated IP 1.1.1.1 to NOT match custom whitelist")
	}
}

func TestManagedTCPDirectDecisionSniffedHostPrecedence(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "china-direct-rules.json")
	doc := map[string]any{
		"schema":    "envara.china-direct-rules",
		"version":   1,
		"enabled":   true,
		"ipv4Cidrs": []string{"114.114.114.0/24", "1.0.1.0/24"},
		"domains":   []string{"cn", "baidu.com"},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(rulesPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	m := newDirectRuleMatcher()
	if err := m.update(directRulesConfig{
		ChinaEnabled:   true,
		ChinaRulesPath: rulesPath,
		CustomHosts:    []string{"git.internal.corp", "10.20.0.0/16"},
	}); err != nil {
		t.Fatal(err)
	}

	chinaIP := netip.MustParseAddr("114.114.114.114")
	customIP := netip.MustParseAddr("10.20.1.5")
	foreignIP := netip.MustParseAddr("1.1.1.1")

	claudeHost := sniffHost([]byte("GET / HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"))
	if claudeHost != "claude.ai" {
		t.Fatalf("expected sniffed HTTP Host claude.ai, got %q", claudeHost)
	}
	if managedTCPDirectDecision(m, chinaIP, claudeHost) {
		t.Fatal("expected claude.ai resolved to a China IP to route via proxy")
	}
	if managedTCPDirectDecision(m, foreignIP, claudeHost) {
		t.Fatal("expected claude.ai resolved to a foreign IP to route via proxy")
	}

	baiduHost := sniffHost([]byte("GET / HTTP/1.1\r\nHost: baidu.com\r\n\r\n"))
	if !managedTCPDirectDecision(m, foreignIP, baiduHost) {
		t.Fatal("expected China domain baidu.com to route direct")
	}
	if !managedTCPDirectDecision(m, chinaIP, "git.internal.corp") {
		t.Fatal("expected custom-whitelisted domain to route direct")
	}
	if !managedTCPDirectDecision(m, customIP, claudeHost) {
		t.Fatal("expected connection to a custom-whitelisted IP to route direct")
	}
	if !managedTCPDirectDecision(m, chinaIP, "") {
		t.Fatal("expected China IP without a sniffed host to route direct")
	}
	if managedTCPDirectDecision(m, foreignIP, "") {
		t.Fatal("expected foreign IP without a sniffed host to route via proxy")
	}
	if !managedTCPDirectDecision(m, chinaIP, "114.114.114.114") {
		t.Fatal("expected China IP literal host to route direct")
	}
}

func TestAttachedAppStrictProxyForcesAllTrafficViaSOCKS5(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "china-direct-rules.json")
	doc := map[string]any{
		"schema":    "envara.china-direct-rules",
		"version":   1,
		"enabled":   true,
		"ipv4Cidrs": []string{"114.114.114.0/24", "1.0.1.0/24"},
		"domains":   []string{"cn", "baidu.com"},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(rulesPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cfgRaw, _ := json.Marshal(map[string]any{
		"chinaEnabled":           true,
		"chinaRulesPath":         rulesPath,
		"customHosts":            []string{"git.internal.corp", "10.20.0.0/16", "192.168.50.10"},
		"attachedAppStrictProxy": true,
	})
	var cfg directRulesConfig
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.AttachedAppStrictProxy {
		t.Fatal("expected attachedAppStrictProxy JSON field to decode")
	}

	m := newDirectRuleMatcher()
	if err := m.update(cfg); err != nil {
		t.Fatal(err)
	}
	if !m.isStrictProxy() {
		t.Fatal("expected strict proxy matcher to report isStrictProxy=true")
	}
	if !m.matchHost("www.baidu.com") || !m.matchHost("git.internal.corp") || !m.matchIP(netip.MustParseAddr("114.114.114.114")) {
		t.Fatal("expected underlying direct rules to still match while strict proxy is enabled")
	}

	chinaIP := netip.MustParseAddr("114.114.114.114")
	customIP := netip.MustParseAddr("10.20.1.5")
	customSingleIP := netip.MustParseAddr("192.168.50.10")
	foreignIP := netip.MustParseAddr("1.1.1.1")
	baiduHost := sniffHost([]byte("GET / HTTP/1.1\r\nHost: baidu.com\r\n\r\n"))
	if baiduHost != "baidu.com" {
		t.Fatalf("expected sniffed baidu.com, got %q", baiduHost)
	}

	cases := []struct {
		name string
		ip   netip.Addr
		host string
	}{
		{name: "China domain baidu.com", ip: foreignIP, host: baiduHost},
		{name: "China domain baidu.com over China IP", ip: chinaIP, host: baiduHost},
		{name: "China IP without host", ip: chinaIP, host: ""},
		{name: "China IP literal host", ip: chinaIP, host: chinaIP.String()},
		{name: "custom whitelist domain", ip: foreignIP, host: "git.internal.corp"},
		{name: "custom whitelist CIDR", ip: customIP, host: ""},
		{name: "custom whitelist single IP", ip: customSingleIP, host: ""},
		{name: "custom whitelist CIDR with domain", ip: customIP, host: "claude.ai"},
		{name: "foreign IP without host", ip: foreignIP, host: ""},
	}
	for _, tc := range cases {
		if managedTCPDirectDecision(m, tc.ip, tc.host) {
			t.Fatalf("expected strict proxy to force %s through SOCKS5, but direct decision returned true", tc.name)
		}
	}

	if err := m.update(directRulesConfig{
		ChinaEnabled:           true,
		ChinaRulesPath:         rulesPath,
		CustomHosts:            []string{"git.internal.corp", "10.20.0.0/16", "192.168.50.10"},
		AttachedAppStrictProxy: false,
	}); err != nil {
		t.Fatal(err)
	}
	if m.isStrictProxy() {
		t.Fatal("expected isStrictProxy=false after disabling attachedAppStrictProxy")
	}
	if !managedTCPDirectDecision(m, foreignIP, baiduHost) {
		t.Fatal("expected baidu.com to route direct when strict proxy is disabled")
	}
	if !managedTCPDirectDecision(m, chinaIP, "") {
		t.Fatal("expected China IP to route direct when strict proxy is disabled")
	}
	if !managedTCPDirectDecision(m, foreignIP, "git.internal.corp") {
		t.Fatal("expected custom whitelist domain to route direct when strict proxy is disabled")
	}
	if !managedTCPDirectDecision(m, customIP, "") {
		t.Fatal("expected custom whitelist CIDR to route direct when strict proxy is disabled")
	}
	if !managedTCPDirectDecision(m, customSingleIP, "") {
		t.Fatal("expected custom whitelist single IP to route direct when strict proxy is disabled")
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
