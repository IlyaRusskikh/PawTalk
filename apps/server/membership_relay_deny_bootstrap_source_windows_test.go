package main

import (
	"net/url"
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

func TestWindowsRelayStoppedMigrationPinPermitsSQLiteWriteWithoutPathSwap(t *testing.T) {
	room := t.TempDir()
	path := filepath.Join(room, membershipDatabaseFile)
	store, err := openMembershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	release, err := pinRelayMigrationCommitSource(room, path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := os.Rename(path, path+"-moved"); err == nil {
		t.Fatal("moved stopped migration source while pinned")
	}
	db, err := openExistingMembershipDatabase(path, url.Values{"mode": {"rw"},
		"_txlock": {"immediate"}, "_pragma": {"foreign_keys(1)", "busy_timeout(5000)"}})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), `PRAGMA user_version=17`); err != nil {
		t.Fatalf("stopped SQLite writer denied by Windows database pin: %v", err)
	}
	var version int
	if err := db.QueryRowContext(t.Context(), `PRAGMA user_version`).Scan(&version); err != nil || version != 17 {
		t.Fatalf("stopped SQLite write not durable in pinned file: %d %v", version, err)
	}
}
