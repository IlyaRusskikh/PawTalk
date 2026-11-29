package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayInstalledSnapshotPinsExactStateAndOwner(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := "pawtalk-012345abcdef"
	room := filepath.Join(root, "var", "lib", "pawtalk-data", project)
	installed := filepath.Join(root, "var", "lib", "pawtalk-manager", "installed.json")
	for _, dir := range []string{room, filepath.Dir(installed)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	body := `{"project":"pawtalk-012345abcdef","volume":"pawtalk-012345abcdef"}`
	write(installed, body)
	write(room+".owner", project)
	currentOwner := func(windows.Handle, bool) bool { return true }
	open := func(room string) (*windowsRelayInstalledSnapshot, error) {
		return pinWindowsRelayInstalledSnapshot(root, room, project, currentOwner)
	}
	digest := sha256.Sum256([]byte(body))
	snapshot, err := open(room)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.digest != hex.EncodeToString(digest[:]) {
		snapshot.close()
		t.Fatal("snapshot did not hash the exact installed bytes")
	}
	if err := os.WriteFile(installed, []byte(body+"\n"), 0600); err == nil {
		snapshot.close()
		t.Fatal("installed file was writable while pinned")
	}
	snapshot.close()
	write(installed, body+"\n")
	fresh, err := open(room)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.digest == hex.EncodeToString(digest[:]) {
		fresh.close()
		t.Fatal("changed installed bytes reused an old digest")
	}
	fresh.close()
	deny := func(dir string) {
		t.Helper()
		if got, err := open(dir); !errors.Is(err, errRelayHostObservationDenied) {
			if got != nil {
				got.close()
			}
			t.Fatalf("unexpected installed snapshot result: %v", err)
		}
	}
	deny(filepath.Join(filepath.Dir(room), project+"-restore-abcdef012345"))
	write(room+".owner", "pawtalk-ffffffffffff")
	deny(room)
	write(room+".owner", project)
	write(installed, `{"project":"pawtalk-012345abcdef","volume":"pawtalk-012345abcdef","volume":"pawtalk-ffffffffffff"}`)
	deny(room)
	write(installed, body)
	link := installed + ".hardlink"
	if err := os.Link(installed, link); err != nil {
		t.Fatal(err)
	}
	deny(room)
}
