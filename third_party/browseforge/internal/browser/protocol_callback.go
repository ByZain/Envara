package browser

import (
	"strings"
	"sync"
	"time"
	"unicode"

	playwright "github.com/playwright-community/playwright-go"
)

const (
	protocolCallbackMaxEvents   = 32
	protocolCallbackMaxRecent   = 64
	protocolCallbackDedupWindow = 2 * time.Second
)

var allowedProtocolCallbackSchemes = map[string]struct{}{
	"claude":          {},
	"vscode":          {},
	"vscode-insiders": {},
	"cursor":          {},
	"notion":          {},
	"obsidian":        {},
}

func applyProtocolHandlerExclusions(prefs map[string]any) {
	if prefs == nil {
		return
	}
	protocolHandler, ok := prefs["protocol_handler"].(map[string]any)
	if !ok || protocolHandler == nil {
		protocolHandler = map[string]any{}
	}
	excludedSchemes, ok := protocolHandler["excluded_schemes"].(map[string]any)
	if !ok || excludedSchemes == nil {
		excludedSchemes = map[string]any{}
	}
	for scheme := range allowedProtocolCallbackSchemes {
		excludedSchemes[scheme] = true
	}
	protocolHandler["excluded_schemes"] = excludedSchemes
	prefs["protocol_handler"] = protocolHandler
}

type ProtocolCallbackEvent struct {
	Seq        uint64 `json:"seq"`
	ProfileID  string `json:"profile_id"`
	Scheme     string `json:"scheme"`
	URL        string `json:"url"`
	CapturedAt string `json:"captured_at"`
}

func parseProtocolCallbackURL(raw string) (scheme, cleaned string, ok bool) {
	cleaned = strings.TrimSpace(raw)
	if len(cleaned) < 1 || len(cleaned) > 4096 {
		return "", "", false
	}
	for _, r := range cleaned {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '"' || r == '\'' {
			return "", "", false
		}
	}
	separator := strings.Index(cleaned, "://")
	if separator <= 0 {
		return "", "", false
	}
	scheme = strings.ToLower(cleaned[:separator])
	if _, allowed := allowedProtocolCallbackSchemes[scheme]; !allowed {
		return "", "", false
	}
	return scheme, scheme + cleaned[separator:], true
}

type protocolCallbackStore struct {
	mu      sync.Mutex
	nextSeq uint64
	events  []ProtocolCallbackEvent
	recent  map[string]time.Time
}

func (s *protocolCallbackStore) pruneRecentLocked(now time.Time) {
	for key, seenAt := range s.recent {
		if now.Sub(seenAt) >= protocolCallbackDedupWindow {
			delete(s.recent, key)
		}
	}
	for len(s.recent) > protocolCallbackMaxRecent {
		var oldestKey string
		var oldestTime time.Time
		found := false
		for key, seenAt := range s.recent {
			if !found || seenAt.Before(oldestTime) {
				oldestKey = key
				oldestTime = seenAt
				found = true
			}
		}
		if !found {
			break
		}
		delete(s.recent, oldestKey)
	}
}

func (m *Manager) RecordProtocolCallback(profileID, rawURL string) bool {
	if m == nil {
		return false
	}
	scheme, cleaned, ok := parseProtocolCallbackURL(rawURL)
	if !ok {
		return false
	}
	now := time.Now().UTC()
	key := profileID + "\x00" + cleaned
	store := &m.protocolCallbacks
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.recent == nil {
		store.recent = make(map[string]time.Time)
	}
	if seenAt, exists := store.recent[key]; exists && now.Sub(seenAt) < protocolCallbackDedupWindow {
		return false
	}
	store.recent[key] = now
	if len(store.recent) > protocolCallbackMaxRecent {
		store.pruneRecentLocked(now)
	}
	store.nextSeq++
	store.events = append(store.events, ProtocolCallbackEvent{
		Seq:        store.nextSeq,
		ProfileID:  profileID,
		Scheme:     scheme,
		URL:        cleaned,
		CapturedAt: now.Format(time.RFC3339Nano),
	})
	if len(store.events) > protocolCallbackMaxEvents {
		trimmed := make([]ProtocolCallbackEvent, protocolCallbackMaxEvents)
		copy(trimmed, store.events[len(store.events)-protocolCallbackMaxEvents:])
		store.events = trimmed
	}
	return true
}

func (m *Manager) ListProtocolCallbacks(afterSeq uint64) []ProtocolCallbackEvent {
	if m == nil {
		return []ProtocolCallbackEvent{}
	}
	store := &m.protocolCallbacks
	store.mu.Lock()
	defer store.mu.Unlock()
	events := make([]ProtocolCallbackEvent, 0, len(store.events))
	for _, event := range store.events {
		if event.Seq > afterSeq {
			events = append(events, event)
		}
	}
	return events
}

func (m *Manager) installProtocolCallbackContext(session *Session) {
	defer func() { _ = recover() }()
	if m == nil || session == nil || session.Context == nil {
		return
	}
	record := func(raw string) {
		m.RecordProtocolCallback(session.ProfileID, raw)
	}
	_ = session.Context.ExposeBinding("__envaraReportProtocolCallback", func(source *playwright.BindingSource, args ...any) any {
		if len(args) > 0 {
			if value, ok := args[0].(string); ok {
				record(value)
			}
		}
		return nil
	})
	_ = session.Context.AddInitScript(playwright.Script{Content: playwright.String(protocolCallbackInitScript)})
}

func (m *Manager) attachProtocolCallbackPage(session *Session, page playwright.Page) {
	defer func() { _ = recover() }()
	if m == nil || session == nil || session.Context == nil || page == nil || session.RuntimeID == "camoufox" {
		return
	}
	if session.closed.Load() || page.IsClosed() {
		return
	}
	cdp, err := session.Context.NewCDPSession(page)
	if err != nil || cdp == nil {
		return
	}
	if page.IsClosed() {
		_ = cdp.Detach()
		return
	}
	page.OnClose(func(playwright.Page) {
		go func() {
			defer func() { _ = recover() }()
			_ = cdp.Detach()
		}()
	})
	report := func(ev any, keys ...string) {
		params, ok := ev.(map[string]any)
		if !ok || params == nil {
			return
		}
		for _, key := range keys {
			var current any = params
			for _, part := range strings.Split(key, ".") {
				node, ok := current.(map[string]any)
				if !ok {
					current = nil
					break
				}
				current = node[part]
			}
			if value, ok := current.(string); ok && value != "" {
				m.RecordProtocolCallback(session.ProfileID, value)
			}
		}
	}

	cdp.On("Page.frameRequestedNavigation", func(params any) {
		report(params, "url")
	})
	cdp.On("Page.frameScheduledNavigation", func(params any) {
		report(params, "url")
	})
	cdp.On("Page.windowOpen", func(params any) {
		report(params, "url")
	})
	cdp.On("Network.requestWillBeSent", func(params any) {
		report(params, "url", "request.url", "redirectResponse.headers.location", "redirectResponse.headers.Location")
	})
	cdp.On("Network.responseReceivedExtraInfo", func(params any) {
		report(params, "headers.location", "headers.Location")
	})

	_, _ = cdp.Send("Page.enable", nil)
	_, _ = cdp.Send("Network.enable", nil)
}

const protocolCallbackInitScript = `(() => {
	if (window.__envaraProtocolCallbackInstalled) {
		return;
	}
	window.__envaraProtocolCallbackInstalled = true;

	const schemes = ["claude", "vscode", "vscode-insiders", "cursor", "notion", "obsidian"];
	const schemeFor = (value) => {
		if (value === null || value === undefined) {
			return "";
		}
		const href = String(value).trim();
		const lower = href.toLowerCase();
		for (const scheme of schemes) {
			if (lower.startsWith(scheme + "://")) {
				return scheme;
			}
		}
		return "";
	};
	const report = (value) => {
		try {
			if (typeof window.__envaraReportProtocolCallback === "function") {
				window.__envaraReportProtocolCallback(String(value).trim());
			}
		} catch (_) {
		}
	};

	document.addEventListener("click", (event) => {
		const target = event.target;
		const anchor = target && typeof target.closest === "function" ? target.closest("a[href]") : null;
		if (!anchor) {
			return;
		}
		const href = anchor.getAttribute("href") || anchor.href || "";
		if (!schemeFor(href)) {
			return;
		}
		event.preventDefault();
		event.stopPropagation();
		report(href);
	}, true);

	const originalOpen = window.open;
	window.open = function(url, ...args) {
		if (schemeFor(url)) {
			report(url);
			return null;
		}
		return typeof originalOpen === "function" ? originalOpen.call(window, url, ...args) : null;
	};

	if (typeof HTMLAnchorElement !== "undefined" && HTMLAnchorElement.prototype && typeof HTMLAnchorElement.prototype.click === "function") {
		const originalAnchorClick = HTMLAnchorElement.prototype.click;
		HTMLAnchorElement.prototype.click = function() {
			const href = this.getAttribute("href") || this.href || "";
			if (schemeFor(href)) {
				report(href);
				return;
			}
			return originalAnchorClick.call(this);
		};
	}
})();`
