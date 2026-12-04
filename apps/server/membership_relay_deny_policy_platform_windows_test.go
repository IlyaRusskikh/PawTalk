package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func runPlatformDenyPolicyResetWorker(t *testing.T, ctx context.Context, root, room, project string, input io.Reader, output io.Writer) error {
	t.Helper()
	longRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if root != longRoot {
		relative, err := filepath.Rel(root, room)
		if err != nil {
			t.Fatal(err)
		}
		root, room = longRoot, filepath.Join(longRoot, relative)
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	metadata := []byte(`{"project":"` + project + `","volume":"` + project + `"}`)
	if err := os.WriteFile(filepath.Join(control, "installed.json"), metadata, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(room+".owner", []byte(project), 0600); err != nil {
		t.Fatal(err)
	}
	volume, err := openWindowsRelayPinnedObject(room, true)
	if err != nil {
		t.Fatal(err)
	}
	defer volume.Close()
	digest := sha256.Sum256(metadata)
	return runWindowsRelayResetWorker(ctx, root, room, hex.EncodeToString(digest[:]), windows.Handle(volume.Fd()),
		func(windows.Handle, bool) bool { return true }, input, output)
}
