//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func buildMinimalClientHello(sni string) []byte {
	hostBytes := []byte(sni)
	sniEntry := append([]byte{0x00, byte(len(hostBytes) >> 8), byte(len(hostBytes))}, hostBytes...)
	sniList := append([]byte{byte(len(sniEntry) >> 8), byte(len(sniEntry))}, sniEntry...)
	ext := append([]byte{0x00, 0x00, byte(len(sniList) >> 8), byte(len(sniList))}, sniList...)
	extBlock := append([]byte{byte(len(ext) >> 8), byte(len(ext))}, ext...)

	hsBody := make([]byte, 0, 128)
	hsBody = append(hsBody, 0x03, 0x03)              // TLS 1.2
	hsBody = append(hsBody, make([]byte, 32)...)     // Random
	hsBody = append(hsBody, 0x00)                    // SessionID len
	hsBody = append(hsBody, 0x00, 0x02, 0x13, 0x01)  // CipherSuites
	hsBody = append(hsBody, 0x01, 0x00)              // Compression
	hsBody = append(hsBody, extBlock...)

	hs := append([]byte{0x01, byte(len(hsBody) >> 16), byte(len(hsBody) >> 8), byte(len(hsBody))}, hsBody...)
	rec := append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

func TestSniffHostTLSSNIAndHTTPHost(t *testing.T) {
	hello := buildMinimalClientHello("claude.ai")
	if got := sniffHost(hello); got != "claude.ai" {
		t.Fatalf("expected TLS SNI claude.ai, got %q", got)
	}
	httpReq := []byte("GET / HTTP/1.1\r\nHost: api.anthropic.com:443\r\nConnection: close\r\n\r\n")
	if got := sniffHost(httpReq); got != "api.anthropic.com" {
		t.Fatalf("expected HTTP Host api.anthropic.com, got %q", got)
	}
	if got := sniffHost([]byte("GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n")); got != "" {
		t.Fatalf("expected IP Host to be ignored, got %q", got)
	}
}

func TestSocksRouteValidation(t *testing.T) {
	if !(socksRoute{Host: "127.0.0.1", Port: 10808, Username: "u", Password: "p"}).valid() {
		t.Fatal("expected loopback socks route to be valid")
	}
	if (socksRoute{Host: "192.168.1.1", Port: 10808, Username: "u", Password: "p"}).valid() {
		t.Fatal("expected non-loopback socks route to be rejected")
	}
	if (socksRoute{Host: "127.0.0.1", Port: 10808, Username: "", Password: "p"}).valid() {
		t.Fatal("expected empty username socks route to be rejected")
	}
}

func TestCompetingPrefixDetection(t *testing.T) {
	if !isCompetingPublicIPv4Prefix(netip.MustParsePrefix("0.0.0.0/0")) {
		t.Fatal("expected 0.0.0.0/0 to be competing")
	}
	if !isCompetingPublicIPv4Prefix(netip.MustParsePrefix("198.18.0.0/15")) {
		t.Fatal("expected 198.18.0.0/15 FakeIP pool to be competing")
	}
	if isCompetingPublicIPv4Prefix(netip.MustParsePrefix("10.0.0.0/8")) {
		t.Fatal("expected private 10.0.0.0/8 to NOT be competing")
	}
	if isCompetingPublicIPv4Prefix(netip.MustParsePrefix("192.168.0.0/16")) {
		t.Fatal("expected private 192.168.0.0/16 to NOT be competing")
	}
	if !isCompetingPublicIPv6Prefix(netip.MustParsePrefix("2000::/3")) {
		t.Fatal("expected 2000::/3 to be competing")
	}
}

func TestSpawnSuspendedAndJobObjectAttach(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "envara-win-tun-router-test.exe")
	build := exec.Command("go", "build", "-tags", "with_gvisor", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// Verify --check-conflict runs unprivileged and outputs valid JSON.
	checkOut, err := exec.Command(binPath, "--check-conflict").Output()
	if err != nil {
		t.Fatalf("--check-conflict failed: %v", err)
	}
	var conflict tunRouteConflict
	if err := json.Unmarshal(checkOut, &conflict); err != nil {
		t.Fatalf("--check-conflict invalid JSON: %v (%s)", err, string(checkOut))
	}

	// Verify --spawn-suspended launches cmd.exe suspended, allows Job attach, then resumes & exits 0.
	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = `C:\Windows\System32\cmd.exe`
	}
	cmd := exec.Command(binPath, "--spawn-suspended")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	req, _ := json.Marshal(map[string]any{
		"executablePath": comspec,
		"args":           []string{"/c", "exit", "0"},
		"cwd":            t.TempDir(),
		"env":            map[string]string{"SystemRoot": os.Getenv("SystemRoot"), "COMSPEC": comspec},
	})
	if _, err := stdin.Write(append(req, '\n')); err != nil {
		t.Fatal(err)
	}

	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		t.Fatalf("expected spawned line, got EOF: %v", scanner.Err())
	}
	var spawned map[string]any
	if err := json.Unmarshal(scanner.Bytes(), &spawned); err != nil {
		t.Fatalf("invalid spawned JSON: %v", err)
	}
	if spawned["type"] != "spawned" {
		t.Fatalf("expected type=spawned, got %v", spawned)
	}
	pid := uint32(spawned["pid"].(float64))
	ctStr := strings.TrimSpace(spawned["creationTime"].(string))
	ct, err := strconv.ParseUint(ctStr, 10, 64)
	if err != nil || pid == 0 || ct == 0 {
		t.Fatalf("invalid pid/creationTime: pid=%d ct=%q err=%v", pid, ctStr, err)
	}

	// Attach suspended process to a dedicated Job Object and verify membership before resume.
	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob failed: %v", err)
	}
	defer windows.CloseHandle(job)
	if err := verifyAndAttachProcess(pid, ct, job); err != nil {
		t.Fatalf("verifyAndAttachProcess failed: %v", err)
	}
	mgr := newWindowsJobManager()
	if err := mgr.add("sess_test_1", job); err != nil {
		t.Fatalf("mgr.add failed: %v", err)
	}
	if gotSession, ok := mgr.isPIDInJobs(pid); !ok || gotSession != "sess_test_1" {
		t.Fatalf("expected PID %d in sess_test_1, got (%q, %v)", pid, gotSession, ok)
	}
	if active, err := jobActiveProcessCount(job); err != nil || active != 1 {
		t.Fatalf("expected active job process count 1 before resume, got (%d, %v)", active, err)
	}

	// Resume and wait for clean exit 0.
	_, _ = stdin.Write([]byte("{\"op\":\"resume\"}\n"))
	if !scanner.Scan() {
		t.Fatal("expected resumed line")
	}
	if !strings.Contains(scanner.Text(), `"type":"resumed"`) {
		t.Fatalf("unexpected resumed line: %s", scanner.Text())
	}
	if !scanner.Scan() {
		t.Fatal("expected exited line")
	}
	if !strings.Contains(scanner.Text(), `"type":"exited"`) || !strings.Contains(scanner.Text(), `"exitCode":0`) {
		t.Fatalf("unexpected exited line: %s", scanner.Text())
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("spawner process wait failed: %v", err)
	}
	if active, err := jobActiveProcessCount(job); err != nil || active != 0 {
		t.Fatalf("expected active job process count 0 after exit, got (%d, %v)", active, err)
	}
}

func TestCollectAppExecutablesSquirrelLayout(t *testing.T) {
	root := t.TempDir()
	outer := filepath.Join(root, "claude.exe")
	innerDir := filepath.Join(root, "app-0.9.0")
	if err := os.MkdirAll(innerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(innerDir, "claude.exe")
	helper := filepath.Join(innerDir, "chrome_proxy.exe")
	for _, p := range []string{outer, inner, helper} {
		if err := os.WriteFile(p, []byte("stub"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found := collectAppExecutables(outer)
	if len(found) != 3 {
		t.Fatalf("expected 3 executables in Squirrel layout, got %d: %v", len(found), found)
	}
}

func TestDirectRuleMatcher(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "china-direct-rules.json")
	doc := map[string]any{
		"schema":    "envara.china-direct-rules",
		"version":   1,
		"enabled":   true,
		"ipv4Cidrs": []string{"114.114.114.0/24", "223.5.5.0/24", "1.0.1.0/24", "1.0.2.0/23"},
		"domains":   []string{"cn", "qq.com", "baidu.com", "aliyun.com"},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(rulesPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	m := newDirectRuleMatcher()
	m.update(directRulesConfig{
		ChinaEnabled:   true,
		ChinaRulesPath: rulesPath,
		CustomHosts:    []string{"git.internal.corp", "10.20.0.0/16", "192.168.50.10"},
	})

	if !m.matchIP(netip.MustParseAddr("114.114.114.114")) {
		t.Fatal("expected China IPv4 114.114.114.114 to match direct")
	}
	if !m.matchIP(netip.MustParseAddr("1.0.3.200")) {
		t.Fatal("expected merged China IPv4 1.0.3.200 to match direct")
	}
	if !m.matchIP(netip.MustParseAddr("10.20.30.40")) {
		t.Fatal("expected custom CIDR 10.20.30.40 to match direct")
	}
	if !m.matchIP(netip.MustParseAddr("192.168.50.10")) {
		t.Fatal("expected custom IP 192.168.50.10 to match direct")
	}
	if m.matchIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("expected Cloudflare 1.1.1.1 to NOT match direct")
	}
	if !m.matchHost("www.baidu.com") || !m.matchHost("sub.qq.com") || !m.matchHost("foo.cn") {
		t.Fatal("expected China domains to match direct")
	}
	if !m.matchHost("git.internal.corp") {
		t.Fatal("expected custom exact host git.internal.corp to match direct")
	}
	if m.matchHost("sub.git.internal.corp") {
		t.Fatal("expected custom exact host to NOT match subdomains")
	}
	if m.matchHost("claude.ai") || m.matchHost("api.anthropic.com") {
		t.Fatal("expected Anthropic domains to NOT match direct")
	}

	// Disabling China rules must keep custom whitelist active while disabling China IPs/domains.
	m.update(directRulesConfig{
		ChinaEnabled:   false,
		ChinaRulesPath: rulesPath,
		CustomHosts:    []string{"git.internal.corp"},
	})
	if m.matchIP(netip.MustParseAddr("114.114.114.114")) || m.matchHost("www.baidu.com") {
		t.Fatal("expected China rules to be inactive when disabled")
	}
	if !m.matchHost("git.internal.corp") {
		t.Fatal("expected custom whitelist to remain active when China rules disabled")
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

	claudeHost := sniffHost(buildMinimalClientHello("claude.ai"))
	if claudeHost != "claude.ai" {
		t.Fatalf("expected sniffed SNI claude.ai, got %q", claudeHost)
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
