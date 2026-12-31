//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsF7SnapshotRejectsUnscopedParent(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "copy")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if relayV2BrokerSnapshotDirectorySecure(parent, target) {
		t.Fatal("unscoped temporary directory accepted for F7 ciphertext")
	}
}
