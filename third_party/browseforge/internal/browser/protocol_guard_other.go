//go:build !windows

package browser

func injectProtocolGuardWindows(userDataDir, dllPath string) error { return nil }
