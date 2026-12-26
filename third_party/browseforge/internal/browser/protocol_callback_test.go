package browser

import (
	"fmt"
	"strings"
	"testing"
	"time"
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
