package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsRelayDenyBootstrapPinsOnlyExactSingleLinkDatabase(t *testing.T) {
	room := t.TempDir()
	path := filepath.Join(room, membershipDatabaseFile)
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if release, err := pinRelayDenyBootstrapSource(room, path+"-other"); err == nil {
		release()
		t.Fatal("accepted a different database path")
	}
	other := filepath.Join(room, "same-database-link")
	if err := os.Link(path, other); err != nil {
		t.Fatal(err)
	}
	if release, err := pinRelayDenyBootstrapSource(room, path); err == nil {
		release()
		t.Fatal("accepted a multiply linked database")
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	release, err := pinRelayDenyBootstrapSource(room, path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := os.Rename(path, path+"-moved"); err == nil {
		t.Fatal("replaced pinned database path")
	}
}
