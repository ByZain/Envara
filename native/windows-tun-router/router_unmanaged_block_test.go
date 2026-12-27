//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestBlockedUnmanagedExecutableRefcountAndPIDLookup(t *testing.T) {
	executablePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	pid := uint32(os.Getpid())
	handler := newJobSplitHandler(nil, nil)
	defer handler.close()

	if handler.isBlockedUnmanagedPID(pid) {
		t.Fatal("expected current process to be unblocked before registration")
	}

	normalized, ok := handler.incrementBlockedUnmanagedExe(executablePath)
	if !ok || normalized == "" {
		t.Fatalf("incrementBlockedUnmanagedExe(%q) failed", executablePath)
	}
	if count := blockedUnmanagedCount(handler, normalized); count != 1 {
		t.Fatalf("expected refcount 1 after first add, got %d", count)
	}
	if !handler.isBlockedUnmanagedPID(pid) {
		t.Fatalf("expected PID %d to be blocked after adding %q", pid, executablePath)
	}

	if _, ok := handler.incrementBlockedUnmanagedExe(executablePath); !ok {
		t.Fatal("expected second increment to succeed")
	}
	if count := blockedUnmanagedCount(handler, normalized); count != 2 {
		t.Fatalf("expected refcount 2 after second add, got %d", count)
	}
	if !handler.isBlockedUnmanagedPID(pid) {
		t.Fatalf("expected PID %d to remain blocked at refcount 2", pid)
	}

	handler.decrementBlockedUnmanagedExe(executablePath)
	if count := blockedUnmanagedCount(handler, normalized); count != 1 {
		t.Fatalf("expected refcount 1 after first remove, got %d", count)
	}
	if !handler.isBlockedUnmanagedPID(pid) {
		t.Fatalf("expected PID %d to remain blocked at refcount 1", pid)
	}

	handler.decrementBlockedUnmanagedExe(executablePath)
	if count := blockedUnmanagedCount(handler, normalized); count != 0 {
		t.Fatalf("expected refcount 0 after final remove, got %d", count)
	}
	if handler.isBlockedUnmanagedPID(pid) {
		t.Fatalf("expected PID %d to be unblocked after refcount reached 0", pid)
	}
}

func TestSessionUnmanagedExecutableCleanup(t *testing.T) {
	executablePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	pid := uint32(os.Getpid())
	normalized := normalizeExecutablePath(executablePath)
	route := socksRoute{Host: "127.0.0.1", Port: 10808, Username: "envara", Password: "secret"}
	handler := newJobSplitHandler(nil, nil)
	defer handler.close()

	jobA, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob: %v", err)
	}
	if err := handler.addSession("sess-unmanaged_1", jobA, route, executablePath); err != nil {
		_ = windows.CloseHandle(jobA)
		t.Fatalf("addSession session A: %v", err)
	}
	jobB, err := createSessionJob()
	if err != nil {
		handler.stopSession("sess-unmanaged_1")
		t.Fatalf("createSessionJob: %v", err)
	}
	if err := handler.addSession("sess-unmanaged_2", jobB, route, executablePath); err != nil {
		_ = windows.CloseHandle(jobB)
		handler.stopSession("sess-unmanaged_1")
		t.Fatalf("addSession session B: %v", err)
	}

	if count := blockedUnmanagedCount(handler, normalized); count != 2 {
		t.Fatalf("expected two sessions to retain the executable, got refcount %d", count)
	}
	if !handler.isBlockedUnmanagedPID(pid) {
		t.Fatalf("expected PID %d blocked while sessions are active", pid)
	}

	handler.stopSession("sess-unmanaged_1")
	if count := blockedUnmanagedCount(handler, normalized); count != 1 {
		t.Fatalf("expected refcount 1 after stopping one session, got %d", count)
	}
	if !handler.isBlockedUnmanagedPID(pid) {
		t.Fatalf("expected PID %d to remain blocked while one session is active", pid)
	}

	handler.stopSession("sess-unmanaged_2")
	if count := blockedUnmanagedCount(handler, normalized); count != 0 {
		t.Fatalf("expected refcount 0 after stopping all sessions, got %d", count)
	}
	if handler.isBlockedUnmanagedPID(pid) {
		t.Fatalf("expected PID %d to be unblocked after all sessions stop", pid)
	}
}

func TestCollectStrictMatchingAppExecutablesUnmanagedBlock(t *testing.T) {
	root := t.TempDir()
	outer := filepath.Join(root, "claude.exe")
	innerDir := filepath.Join(root, "app-1.2.3")
	inner := filepath.Join(innerDir, "claude.exe")
	unrelated := filepath.Join(root, "unrelated.exe")
	otherInApp := filepath.Join(innerDir, "chrome_proxy.exe")
	if err := os.MkdirAll(innerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, executable := range []string{outer, inner, unrelated, otherInApp} {
		if err := os.WriteFile(executable, []byte("stub"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{name: "outer", input: outer, want: []string{outer, inner}},
		{name: "squirrel-inner", input: inner, want: []string{inner, outer}},
	}
	for _, tc := range cases {
		want := make(map[string]struct{}, len(tc.want))
		for _, executable := range tc.want {
			want[normalizeExecutablePath(executable)] = struct{}{}
		}
		got := collectStrictMatchingAppExecutables(tc.input)
		if len(got) != len(want) {
			t.Fatalf("%s: expected %d strict matches, got %d: %v", tc.name, len(want), len(got), got)
		}
		for _, executable := range got {
			if _, ok := want[executable]; !ok {
				t.Fatalf("%s: unexpected executable %q in %v", tc.name, executable, got)
			}
		}
	}
}

func blockedUnmanagedCount(handler *jobSplitHandler, normalized string) int {
	handler.unmanagedMu.RLock()
	defer handler.unmanagedMu.RUnlock()
	return handler.blockedUnmanagedExes[normalized]
}
