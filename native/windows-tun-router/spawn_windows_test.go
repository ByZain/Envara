//go:build windows

package main

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestNormalizeComparableModulePathHandlesWindowsPrefixesAndCase(t *testing.T) {
	base := `C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__abc\EnvaraPrivacyHook.dll`
	cases := []string{
		base,
		strings.ToLower(base),
		strings.ToUpper(base),
		`\\?\` + base,
		`\\?\` + strings.ToUpper(base),
		`\??\` + base,
		strings.ReplaceAll(base, `\`, `/`),
	}
	want := normalizeComparableModulePath(base)
	if want == "" {
		t.Fatal("normalized path is empty")
	}
	for _, value := range cases {
		if got := normalizeComparableModulePath(value); got != want {
			t.Fatalf("normalizeComparableModulePath(%q) = %q, want %q", value, got, want)
		}
	}
	other := `C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__abc\Other.dll`
	if normalizeComparableModulePath(other) == want {
		t.Fatal("distinct module paths compared equal")
	}
}

func TestProcessModuleEnumerationFindsLoadedModule(t *testing.T) {
	process := windows.CurrentProcess()
	paths, err := processModulePaths(process)
	if err != nil {
		t.Fatalf("processModulePaths: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("expected at least one module in the current process")
	}
	target := paths[0]
	if loaded, err := processHasLoadedPrivacyHookDLL(process, target); err != nil || !loaded {
		t.Fatalf("processHasLoadedPrivacyHookDLL(%q) = %v, %v; want true, nil", target, loaded, err)
	}
	alternate := `\\?\` + strings.ToUpper(target)
	if loaded, err := processHasLoadedPrivacyHookDLL(process, alternate); err != nil || !loaded {
		t.Fatalf("processHasLoadedPrivacyHookDLL(%q) = %v, %v; want true, nil", alternate, loaded, err)
	}
	missing := `C:\Windows\System32\envara-missing-privacy-hook-test.dll`
	loaded, err := processHasLoadedPrivacyHookDLL(process, missing)
	if err != nil {
		t.Fatalf("processHasLoadedPrivacyHookDLL(missing): %v", err)
	}
	if loaded {
		t.Fatal("unexpectedly matched a module that is not loaded")
	}
}
