//go:build !windows

package main

import (
	"context"
	"testing"
)

// The native Electron fixture is available only in the Windows test binary.
// The common HTTPS harness still compiles on Linux for its other scenarios.
func runRelayTypingElectronNativeHTTPS(t *testing.T, _ context.Context, _ string, _ map[string]any) {
	t.Helper()
	t.Fatal("native typing fixture requires Windows")
}
