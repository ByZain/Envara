//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/windows"
)

func buildMinimalClientHello(sni string) []byte {
	hostBytes := []byte(sni)
	sniEntry := append([]byte{0x00, byte(len(hostBytes) >> 8), byte(len(hostBytes))}, hostBytes...)
	sniList := append([]byte{byte(len(sniEntry) >> 8), byte(len(sniEntry))}, sniEntry...)
	ext := append([]byte{0x00, 0x00, byte(len(sniList) >> 8), byte(len(sniList))}, sniList...)
	extBlock := append([]byte{byte(len(ext) >> 8), byte(len(ext))}, ext...)

	hsBody := make([]byte, 0, 128)
	hsBody = append(hsBody, 0x03, 0x03)             // TLS 1.2
	hsBody = append(hsBody, make([]byte, 32)...)    // Random
	hsBody = append(hsBody, 0x00)                   // SessionID len
	hsBody = append(hsBody, 0x00, 0x02, 0x13, 0x01) // CipherSuites
	hsBody = append(hsBody, 0x01, 0x00)             // Compression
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

func TestBuildPipeSDDLGrantsUserSIDAndMediumIntegrityLabel(t *testing.T) {
	const userSID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	sddl := buildPipeSDDL("  " + userSID + "  ")

	for _, want := range []string{
		"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;" + userSID + ")",
		"(A;;0x00100003;;;IU)",
		"S:(ML;;NW;;;ME)",
	} {
		if !strings.Contains(sddl, want) {
			t.Fatalf("expected SDDL %q to contain %q", sddl, want)
		}
	}
	if strings.Index(sddl, "S:(ML;;NW;;;ME)") < strings.Index(sddl, "D:P") {
		t.Fatalf("expected canonical DACL-before-SACL ordering, got %q", sddl)
	}
	if strings.Contains(buildPipeSDDL("not-a-sid"), "not-a-sid") {
		t.Fatal("expected invalid allowed SID to be ignored")
	}

	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("pipe SDDL must be accepted by Windows: %v", err)
	}
	sacl, _, err := descriptor.SACL()
	if err != nil {
		t.Fatalf("expected pipe SDDL to carry a mandatory-label SACL: %v", err)
	}
	if sacl == nil || sacl.AceCount != 1 {
		t.Fatalf("expected exactly one mandatory-label ACE, got %+v", sacl)
	}
	// ACL header is 8 bytes; SYSTEM_MANDATORY_LABEL_ACE is ACE_HEADER(4) +
	// ACCESS_MASK(4) + SID, so the ACE starts at offset 8.
	base := unsafe.Pointer(sacl)
	aceType := *(*byte)(unsafe.Add(base, 8))
	mask := *(*uint32)(unsafe.Add(base, 12))
	sid := (*windows.SID)(unsafe.Add(base, 16))
	if aceType != 0x11 {
		t.Fatalf("expected SYSTEM_MANDATORY_LABEL_ACE_TYPE (0x11), got 0x%x", aceType)
	}
	if mask&0x1 == 0 {
		t.Fatalf("expected NO_WRITE_UP mandatory policy, got mask 0x%x", mask)
	}
	if !sid.IsValid() {
		t.Fatal("expected a valid integrity SID in the mandatory label ACE")
	}
	if got := sid.String(); got != "S-1-16-8192" {
		t.Fatalf("expected Medium mandatory integrity SID S-1-16-8192, got %q", got)
	}
}

func TestUserSIDFromProcessHandleMatchesCurrentToken(t *testing.T) {
	sid, err := userSIDFromProcessHandle(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("derive SID from current process: %v", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("query current token user: %v", err)
	}
	if want := normalizeSIDString(user.User.Sid.String()); sid != want {
		t.Fatalf("expected current user SID %s, got %s", want, sid)
	}
	if _, err := userSIDFromProcessHandle(0); err == nil {
		t.Fatal("expected missing process handle to fail")
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("open current process with query and synchronize rights: %v", err)
	}
	defer windows.CloseHandle(handle)
	if processedSID, err := userSIDFromProcessHandle(handle); err != nil || processedSID != sid {
		t.Fatalf("expected SID %s from process handle, got %s (err %v)", sid, processedSID, err)
	}
}

func TestPipeServerSDDLAllowsClientOpenAndRequiresValidToken(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	currentSID, err := userSIDFromProcessHandle(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("derive current user SID: %v", err)
	}
	pipeName := fmt.Sprintf("envara-wintun-test-%d", time.Now().UnixNano())
	requests := make(chan string, 4)
	server, err := newPipeServer(pipeName, token, currentSID, func(_ *pipeConn, req pipeRequest) {
		requests <- req.Op
	})
	if err != nil {
		t.Fatalf("newPipeServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.serve(ctx) }()
	pipePath, _ := windows.UTF16PtrFromString(`\\.\pipe\` + pipeName)
	t.Cleanup(func() {
		cancel()
		// Closing the pending server handle does not cancel a synchronous
		// ConnectNamedPipe; dial once so the accept loop observes ctx.Done.
		deadline := time.Now().Add(2 * time.Second)
		for {
			select {
			case <-serveDone:
				return
			default:
			}
			if handle, err := windows.CreateFile(pipePath, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
				_ = windows.CloseHandle(handle)
			}
			if time.Now().After(deadline) {
				t.Error("pipe server did not stop after context cancellation")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	openClient := func() windows.Handle {
		deadline := time.Now().Add(2 * time.Second)
		for {
			handle, err := windows.CreateFile(pipePath, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
			if err == nil {
				return handle
			}
			if time.Now().After(deadline) {
				t.Fatalf("open pipe client with GENERIC_READ|GENERIC_WRITE: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	writeRequest := func(handle windows.Handle, line string) {
		data := []byte(line + "\n")
		var written uint32
		if err := windows.WriteFile(handle, data, &written, nil); err != nil {
			t.Fatalf("write pipe request: %v", err)
		}
	}
	readReply := func(handle windows.Handle) string {
		var buf [2048]byte
		var read uint32
		if err := windows.ReadFile(handle, buf[:], &read, nil); err != nil {
			t.Fatalf("read pipe reply: %v", err)
		}
		return strings.TrimSpace(string(buf[:read]))
	}

	// Connecting without a valid token must not count as authenticated.
	waiting := openClient()
	select {
	case <-server.authenticated():
		t.Fatal("pipe must not be marked authenticated before a valid token is presented")
	case <-time.After(100 * time.Millisecond):
	}
	writeRequest(waiting, `{"id":1,"token":"does-not-match","op":"status"}`)
	if reply := readReply(waiting); !strings.Contains(reply, "UNAUTHORIZED") {
		t.Fatalf("expected UNAUTHORIZED reply, got %q", reply)
	}
	_ = windows.CloseHandle(waiting)
	select {
	case <-server.authenticated():
		t.Fatal("rejected client must not mark the pipe authenticated")
	case <-time.After(100 * time.Millisecond):
	}

	client := openClient()
	defer windows.CloseHandle(client)
	writeRequest(client, `{"id":2,"token":"`+token+`","op":"status"}`)
	select {
	case <-server.authenticated():
	case <-time.After(2 * time.Second):
		t.Fatal("expected a valid token to mark the pipe authenticated")
	}
	select {
	case op := <-requests:
		if op != "status" {
			t.Fatalf("expected status request, got %q", op)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected request handler to receive status")
	}
}

type lifecycleMockTun struct {
	name   string
	closed bool
}

func (m *lifecycleMockTun) Read([]byte) (int, error)             { return 0, io.EOF }
func (m *lifecycleMockTun) Write(p []byte) (int, error)          { return len(p), nil }
func (m *lifecycleMockTun) Name() (string, error)                { return m.name, nil }
func (m *lifecycleMockTun) Start() error                         { return nil }
func (m *lifecycleMockTun) Close() error                         { m.closed = true; return nil }
func (m *lifecycleMockTun) UpdateRouteOptions(tun.Options) error { return nil }
func (m *lifecycleMockTun) ReadPacket() ([]byte, func(), error) {
	return nil, func() {}, io.EOF
}

type lifecycleMockStack struct {
	closed bool
}

func (m *lifecycleMockStack) Start() error { return nil }
func (m *lifecycleMockStack) Close() error { m.closed = true; return nil }

func TestDaemonStateOnDemandTunLifecycle(t *testing.T) {
	handler := newJobSplitHandler(nil, nil)
	tunDev := &lifecycleMockTun{name: "EnvaraWinTun"}
	stack := &lifecycleMockStack{}
	cancelCalls := 0
	timerFired := make(chan struct{}, 1)
	conflictTimer := time.AfterFunc(time.Hour, func() {
		select {
		case timerFired <- struct{}{}:
		default:
		}
	})
	state := &daemonState{
		ctx:           context.Background(),
		handler:       handler,
		tun:           tunDev,
		stack:         stack,
		tunCancel:     func() { cancelCalls++ },
		tunName:       "EnvaraWinTun",
		conflictTimer: conflictTimer,
	}

	if got := state.currentTunName(); got != "EnvaraWinTun" {
		t.Fatalf("expected current TUN name EnvaraWinTun, got %q", got)
	}
	if name, err := state.ensureTunStarted(); err != nil || name != "EnvaraWinTun" {
		t.Fatalf("ensureTunStarted should reuse active TUN, got name %q err %v", name, err)
	}
	if tunDev.closed || stack.closed || cancelCalls != 0 {
		t.Fatal("ensureTunStarted must not tear down an existing active TUN")
	}

	handler.routeMu.Lock()
	handler.sessions["active"] = sessionPolicy{}
	handler.routeMu.Unlock()
	state.stopTunIfIdle()
	if tunDev.closed || stack.closed || cancelCalls != 0 {
		t.Fatal("stopTunIfIdle must keep the TUN alive while a session is active")
	}
	if got := state.currentTunName(); got != "EnvaraWinTun" {
		t.Fatalf("expected active TUN name to remain, got %q", got)
	}
	if state.conflictTimer == nil {
		t.Fatal("active TUN should retain its conflict timer")
	}

	handler.routeMu.Lock()
	delete(handler.sessions, "active")
	handler.routeMu.Unlock()
	state.stopTunIfIdle()
	if !tunDev.closed || !stack.closed || cancelCalls != 1 {
		t.Fatalf("expected idle teardown (tun closed=%v stack closed=%v cancel calls=%d)", tunDev.closed, stack.closed, cancelCalls)
	}
	if got := state.currentTunName(); got != "" {
		t.Fatalf("expected empty TUN name after idle teardown, got %q", got)
	}
	if state.tun != nil || state.stack != nil || state.tunCancel != nil {
		t.Fatal("expected TUN lifecycle fields to be cleared after idle teardown")
	}
	if state.conflictTimer != nil {
		t.Fatal("expected conflict timer to be cleared after idle teardown")
	}
	if conflictTimer.Stop() {
		t.Fatal("expected pending conflict timer to be stopped during idle teardown")
	}
	select {
	case <-timerFired:
		t.Fatal("conflict timer fired after idle teardown")
	default:
	}
}
