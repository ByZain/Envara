package browser

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	playwright "github.com/playwright-community/playwright-go"
)

func TestParseProtocolCallbackURL(t *testing.T) {
	valid := []struct {
		raw     string
		scheme  string
		cleaned string
	}{
		{"claude://chat/abc", "claude", "claude://chat/abc"},
		{"Claude://chat/abc", "claude", "claude://chat/abc"},
		{"  vscode://file/project  ", "vscode", "vscode://file/project"},
		{"vscode-insiders://extension/item?x=1", "vscode-insiders", "vscode-insiders://extension/item?x=1"},
		{"cursor://open?url=https%3A%2F%2Fexample.com", "cursor", "cursor://open?url=https%3A%2F%2Fexample.com"},
		{"notion://www.notion.so/page", "notion", "notion://www.notion.so/page"},
		{"obsidian://open?vault=demo", "obsidian", "obsidian://open?vault=demo"},
		{"claude://" + strings.Repeat("a", 4096-len("claude://")), "claude", "claude://" + strings.Repeat("a", 4096-len("claude://"))},
	}
	for _, tc := range valid {
		scheme, cleaned, ok := parseProtocolCallbackURL(tc.raw)
		if !ok {
			t.Fatalf("expected valid URL %q", tc.raw)
		}
		if scheme != tc.scheme || cleaned != tc.cleaned {
			t.Fatalf("parseProtocolCallbackURL(%q) = (%q, %q), want (%q, %q)", tc.raw, scheme, cleaned, tc.scheme, tc.cleaned)
		}
	}

	invalid := []string{
		"",
		"   ",
		"https://example.com",
		"file:///tmp/demo",
		"mailto:user@example.com",
		"unknown://payload",
		"claude:/chat",
		"claude://chat path",
		"claude://chat\tpath",
		"claude://chat\npath",
		"claude://chat\x00path",
		"claude://chat\"path",
		"claude://chat'path",
		"claude://" + strings.Repeat("a", 4096),
	}
	for _, raw := range invalid {
		if scheme, cleaned, ok := parseProtocolCallbackURL(raw); ok {
			t.Fatalf("expected invalid URL %q to be rejected, got (%q, %q)", raw, scheme, cleaned)
		}
	}
}

func TestRecordProtocolCallbackRejectsUnsafeURL(t *testing.T) {
	var manager Manager
	if manager.RecordProtocolCallback("profile", "https://example.com") {
		t.Fatal("expected non-whitelisted scheme to be rejected")
	}
	if manager.RecordProtocolCallback("profile", "claude://chat\nnext") {
		t.Fatal("expected control character to be rejected")
	}
	if events := manager.ListProtocolCallbacks(0); len(events) != 0 {
		t.Fatalf("expected no events, got %d", len(events))
	}
}

func TestRecordProtocolCallbackDedup(t *testing.T) {
	var manager Manager
	raw := "claude://chat?conversation=1"
	if !manager.RecordProtocolCallback("profile-a", "  "+raw+"  ") {
		t.Fatal("expected first callback to be recorded")
	}
	if manager.RecordProtocolCallback("profile-a", raw) {
		t.Fatal("expected duplicate callback within 2s to be dropped")
	}
	if !manager.RecordProtocolCallback("profile-b", raw) {
		t.Fatal("expected same URL for a different profile to be recorded")
	}
	if !manager.RecordProtocolCallback("profile-a", "claude://chat?conversation=2") {
		t.Fatal("expected different URL to be recorded immediately")
	}

	key := "profile-a\x00" + raw
	manager.protocolCallbacks.mu.Lock()
	manager.protocolCallbacks.recent[key] = time.Now().UTC().Add(-(protocolCallbackDedupWindow + time.Second))
	manager.protocolCallbacks.mu.Unlock()

	if !manager.RecordProtocolCallback("profile-a", raw) {
		t.Fatal("expected callback after the dedup window to be recorded")
	}
	events := manager.ListProtocolCallbacks(0)
	if len(events) != 4 {
		t.Fatalf("expected 4 events, got %d", len(events))
	}
}

func TestProtocolCallbackRingCapacity(t *testing.T) {
	var manager Manager
	const total = 40
	for i := 0; i < total; i++ {
		raw := fmt.Sprintf("vscode://envara/test?n=%d", i)
		if !manager.RecordProtocolCallback("profile", raw) {
			t.Fatalf("expected callback %d to be recorded", i)
		}
	}
	events := manager.ListProtocolCallbacks(0)
	if len(events) != protocolCallbackMaxEvents {
		t.Fatalf("expected %d retained events, got %d", protocolCallbackMaxEvents, len(events))
	}
	for i, event := range events {
		wantSeq := uint64(total-protocolCallbackMaxEvents+i+1)
		if event.Seq != wantSeq {
			t.Fatalf("event %d has seq %d, want %d", i, event.Seq, wantSeq)
		}
		if event.Scheme != "vscode" {
			t.Fatalf("event %d has scheme %q", i, event.Scheme)
		}
		if event.CapturedAt == "" {
			t.Fatalf("event %d has empty captured_at", i)
		}
	}
	if first, last := events[0], events[len(events)-1]; first.Seq != 9 || last.Seq != 40 {
		t.Fatalf("unexpected retained seq range %d..%d", first.Seq, last.Seq)
	}
}

func TestListProtocolCallbacksAfterSeq(t *testing.T) {
	var manager Manager
	for i := 0; i < 5; i++ {
		if !manager.RecordProtocolCallback("profile", fmt.Sprintf("notion://page/%d", i)) {
			t.Fatalf("expected callback %d to be recorded", i)
		}
	}
	tests := []struct {
		after uint64
		want  []uint64
	}{
		{0, []uint64{1, 2, 3, 4, 5}},
		{2, []uint64{3, 4, 5}},
		{5, nil},
		{99, nil},
	}
	for _, tc := range tests {
		events := manager.ListProtocolCallbacks(tc.after)
		if len(events) != len(tc.want) {
			t.Fatalf("afterSeq %d returned %d events, want %d", tc.after, len(events), len(tc.want))
		}
		for i, event := range events {
			if event.Seq != tc.want[i] {
				t.Fatalf("afterSeq %d event %d has seq %d, want %d", tc.after, i, event.Seq, tc.want[i])
			}
		}
	}
}

func TestProtocolCallbackInitScriptIncludesAnchorClickAndSchemes(t *testing.T) {
	if !strings.Contains(protocolCallbackInitScript, "HTMLAnchorElement.prototype.click") {
		t.Fatal("expected protocol callback init script to wrap HTMLAnchorElement.prototype.click")
	}
	for _, scheme := range []string{"claude", "vscode", "vscode-insiders", "cursor", "notion", "obsidian"} {
		if !strings.Contains(protocolCallbackInitScript, "\""+scheme+"\"") {
			t.Fatalf("expected protocol callback init script to include scheme %q", scheme)
		}
	}
}

func TestApplyProtocolHandlerExclusions(t *testing.T) {
	prefs := map[string]any{
		"protocol_handler": map[string]any{
			"allowed": true,
			"excluded_schemes": map[string]any{
				"custom-scheme": true,
				"claude":        false,
			},
		},
		"unrelated": "keep",
	}
	applyProtocolHandlerExclusions(prefs)

	if prefs["unrelated"] != "keep" {
		t.Fatalf("expected unrelated preference to be preserved, got %#v", prefs["unrelated"])
	}
	protocolHandler, ok := prefs["protocol_handler"].(map[string]any)
	if !ok {
		t.Fatalf("expected protocol_handler object, got %#v", prefs["protocol_handler"])
	}
	if protocolHandler["allowed"] != true {
		t.Fatalf("expected existing protocol_handler keys to be preserved, got %#v", protocolHandler["allowed"])
	}
	excludedSchemes, ok := protocolHandler["excluded_schemes"].(map[string]any)
	if !ok {
		t.Fatalf("expected excluded_schemes object, got %#v", protocolHandler["excluded_schemes"])
	}
	if excludedSchemes["custom-scheme"] != true {
		t.Fatalf("expected existing excluded schemes to be preserved, got %#v", excludedSchemes["custom-scheme"])
	}
	for _, scheme := range []string{"claude", "vscode", "vscode-insiders", "cursor", "notion", "obsidian"} {
		if value, ok := excludedSchemes[scheme].(bool); !ok || !value {
			t.Fatalf("expected excluded_schemes[%q] to be true, got %#v", scheme, excludedSchemes[scheme])
		}
	}
}

type protocolTestCDP struct {
	mu          sync.Mutex
	sends       []string
	detachCalls atomic.Int32
	detachStart chan struct{}
	detachBlock chan struct{}
	detachDone  chan struct{}
	detachOnce  sync.Once
}

func (c *protocolTestCDP) Emit(string, ...any) bool            { return false }
func (c *protocolTestCDP) ListenerCount(string) int            { return 0 }
func (c *protocolTestCDP) On(string, any)                      {}
func (c *protocolTestCDP) Once(string, any)                    {}
func (c *protocolTestCDP) RemoveListener(string, any)          {}
func (c *protocolTestCDP) RemoveListeners(string)              {}
func (c *protocolTestCDP) OnClose(func(playwright.CDPSession)) {}
func (c *protocolTestCDP) Send(method string, params map[string]any) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sends = append(c.sends, method)
	return nil, nil
}
func (c *protocolTestCDP) Detach() error {
	c.detachCalls.Add(1)
	if c.detachStart != nil {
		select {
		case c.detachStart <- struct{}{}:
		default:
		}
	}
	if c.detachBlock != nil {
		<-c.detachBlock
	}
	if c.detachDone != nil {
		c.detachOnce.Do(func() { close(c.detachDone) })
	}
	return nil
}
func (c *protocolTestCDP) sentMethods() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.sends...)
}

type protocolTestPage struct {
	playwright.Page
	closed  atomic.Bool
	mu      sync.Mutex
	onClose []func(playwright.Page)
}

func (p *protocolTestPage) IsClosed() bool { return p.closed.Load() }
func (p *protocolTestPage) OnClose(fn func(playwright.Page)) {
	p.mu.Lock()
	p.onClose = append(p.onClose, fn)
	p.mu.Unlock()
}
func (p *protocolTestPage) closeListenerCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.onClose)
}
func (p *protocolTestPage) closeExternally() {
	p.closed.Store(true)
	p.mu.Lock()
	callbacks := append([]func(playwright.Page){}, p.onClose...)
	p.mu.Unlock()
	for _, fn := range callbacks {
		fn(p)
	}
}

type protocolTestContext struct {
	playwright.BrowserContext
	mu         sync.Mutex
	onPage     func(playwright.Page)
	pages      []playwright.Page
	newCDP     func(playwright.Page) (playwright.CDPSession, error)
	newCalls   atomic.Int32
	cdpEntered chan struct{}
}

func (c *protocolTestContext) OnClose(func(playwright.BrowserContext)) {}
func (c *protocolTestContext) Close(...playwright.BrowserContextCloseOptions) error {
	return nil
}
func (c *protocolTestContext) OnPage(fn func(playwright.Page)) {
	c.mu.Lock()
	c.onPage = fn
	c.mu.Unlock()
}
func (c *protocolTestContext) pageObserver() func(playwright.Page) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.onPage
}
func (c *protocolTestContext) Pages() []playwright.Page {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]playwright.Page(nil), c.pages...)
}
func (c *protocolTestContext) setPages(pages ...playwright.Page) {
	c.mu.Lock()
	c.pages = pages
	c.mu.Unlock()
}
func (c *protocolTestContext) NewCDPSession(page any) (playwright.CDPSession, error) {
	c.newCalls.Add(1)
	if c.cdpEntered != nil {
		select {
		case c.cdpEntered <- struct{}{}:
		default:
		}
	}
	if c.newCDP != nil {
		if pg, ok := page.(playwright.Page); ok {
			return c.newCDP(pg)
		}
	}
	return nil, nil
}

func waitForProtocolSends(t *testing.T, cdp *protocolTestCDP) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		methods := cdp.sentMethods()
		enabledPage, enabledNetwork := false, false
		for _, method := range methods {
			if method == "Page.enable" {
				enabledPage = true
			}
			if method == "Network.enable" {
				enabledNetwork = true
			}
		}
		if enabledPage && enabledNetwork {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("CDP session not enabled, methods = %v", cdp.sentMethods())
}

func waitForProtocolDetach(t *testing.T, cdp *protocolTestCDP) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if cdp.detachCalls.Load() == 1 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("cdp.Detach calls = %d, want 1", cdp.detachCalls.Load())
}

func TestObserveSessionInitialPagesAttachOffEventThread(t *testing.T) {
	cdp := &protocolTestCDP{}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	ctx := &protocolTestContext{
		cdpEntered: entered,
		newCDP: func(playwright.Page) (playwright.CDPSession, error) {
			<-release
			return cdp, nil
		},
	}
	page := &protocolTestPage{}
	ctx.setPages(page)
	session := &Session{ID: "protocol-initial", ProfileID: "profile", Context: ctx}
	mgr := &Manager{sessions: map[string]*Session{session.ID: session}}

	observed := make(chan struct{})
	go func() {
		mgr.observeSession(session)
		close(observed)
	}()
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("observeSession blocked on protocol callback attach")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("protocol callback attach did not start")
	}

	close(release)
	waitForProtocolSends(t, cdp)
	page.closeExternally()
	waitForProtocolDetach(t, cdp)
}

func TestObserveSessionOnPageDoesNotBlockEventThread(t *testing.T) {
	cdp := &protocolTestCDP{}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	ctx := &protocolTestContext{
		cdpEntered: entered,
		newCDP: func(playwright.Page) (playwright.CDPSession, error) {
			<-release
			return cdp, nil
		},
	}
	session := &Session{ID: "protocol-new-tab", ProfileID: "profile", Context: ctx}
	mgr := &Manager{sessions: map[string]*Session{session.ID: session}}
	mgr.observeSession(session)

	watch := ctx.pageObserver()
	if watch == nil {
		t.Fatal("observeSession did not register OnPage")
	}
	page := &protocolTestPage{}
	dispatched := make(chan struct{})
	go func() {
		watch(page)
		close(dispatched)
	}()
	select {
	case <-dispatched:
	case <-time.After(time.Second):
		t.Fatal("Context.OnPage blocked on protocol callback attach")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("protocol callback attach did not start")
	}
	if got := page.closeListenerCount(); got != 1 {
		t.Fatalf("new page close observers while attach pending = %d, want 1", got)
	}

	close(release)
	waitForProtocolSends(t, cdp)
	if got := page.closeListenerCount(); got != 2 {
		t.Fatalf("new page close observers after attach = %d, want 2", got)
	}
	page.closeExternally()
	waitForProtocolDetach(t, cdp)
}

func TestAttachProtocolCallbackPageSkipsClosedTargets(t *testing.T) {
	t.Run("closed session", func(t *testing.T) {
		cdp := &protocolTestCDP{}
		ctx := &protocolTestContext{
			newCDP: func(playwright.Page) (playwright.CDPSession, error) { return cdp, nil },
		}
		session := &Session{ID: "protocol-closed-session", ProfileID: "profile", Context: ctx}
		session.closed.Store(true)
		page := &protocolTestPage{}
		mgr := &Manager{sessions: map[string]*Session{session.ID: session}}

		mgr.attachProtocolCallbackPage(session, page)

		if got := ctx.newCalls.Load(); got != 0 {
			t.Fatalf("NewCDPSession calls = %d, want 0", got)
		}
		if got := page.closeListenerCount(); got != 0 {
			t.Fatalf("page close observers = %d, want 0", got)
		}
	})

	t.Run("closed page", func(t *testing.T) {
		cdp := &protocolTestCDP{}
		ctx := &protocolTestContext{
			newCDP: func(playwright.Page) (playwright.CDPSession, error) { return cdp, nil },
		}
		session := &Session{ID: "protocol-closed-page", ProfileID: "profile", Context: ctx}
		page := &protocolTestPage{}
		page.closed.Store(true)
		mgr := &Manager{sessions: map[string]*Session{session.ID: session}}

		mgr.attachProtocolCallbackPage(session, page)

		if got := ctx.newCalls.Load(); got != 0 {
			t.Fatalf("NewCDPSession calls = %d, want 0", got)
		}
		if got := page.closeListenerCount(); got != 0 {
			t.Fatalf("page close observers = %d, want 0", got)
		}
	})

	t.Run("page closes while NewCDPSession is in flight", func(t *testing.T) {
		cdp := &protocolTestCDP{}
		page := &protocolTestPage{}
		ctx := &protocolTestContext{
			newCDP: func(playwright.Page) (playwright.CDPSession, error) {
				page.closed.Store(true)
				return cdp, nil
			},
		}
		session := &Session{ID: "protocol-race", ProfileID: "profile", Context: ctx}
		mgr := &Manager{sessions: map[string]*Session{session.ID: session}}

		mgr.attachProtocolCallbackPage(session, page)

		if got := cdp.detachCalls.Load(); got != 1 {
			t.Fatalf("cdp.Detach calls = %d, want 1", got)
		}
		if methods := cdp.sentMethods(); len(methods) != 0 {
			t.Fatalf("unexpected CDP sends after page closed: %v", methods)
		}
		if got := page.closeListenerCount(); got != 0 {
			t.Fatalf("page close observers = %d, want 0", got)
		}
	})
}

func TestAttachProtocolCallbackPageDetachesOnCloseWithoutBlocking(t *testing.T) {
	cdp := &protocolTestCDP{
		detachStart: make(chan struct{}, 1),
		detachBlock: make(chan struct{}),
		detachDone:  make(chan struct{}),
	}
	ctx := &protocolTestContext{
		newCDP: func(playwright.Page) (playwright.CDPSession, error) { return cdp, nil },
	}
	session := &Session{ID: "protocol-detach", ProfileID: "profile", Context: ctx}
	page := &protocolTestPage{}
	mgr := &Manager{sessions: map[string]*Session{session.ID: session}}

	mgr.attachProtocolCallbackPage(session, page)
	waitForProtocolSends(t, cdp)
	if got := page.closeListenerCount(); got != 1 {
		t.Fatalf("page close observers = %d, want 1", got)
	}

	closed := make(chan struct{})
	go func() {
		page.closeExternally()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("page close callback blocked on cdp.Detach")
	}
	select {
	case <-cdp.detachStart:
	case <-time.After(time.Second):
		t.Fatal("cdp.Detach was not invoked after page close")
	}
	if got := cdp.detachCalls.Load(); got != 1 {
		t.Fatalf("cdp.Detach calls before release = %d, want 1", got)
	}

	close(cdp.detachBlock)
	select {
	case <-cdp.detachDone:
	case <-time.After(time.Second):
		t.Fatal("cdp.Detach did not finish after release")
	}
	if got := cdp.detachCalls.Load(); got != 1 {
		t.Fatalf("cdp.Detach calls = %d, want 1", got)
	}
}
