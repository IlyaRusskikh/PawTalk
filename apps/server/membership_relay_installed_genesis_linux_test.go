//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Test-only installed genesis process for the hosted EAR-24 Compose gate.
// The Manager pins this exact container PID and serves its existing authority
// socket. Ordinary Server startup never runs this helper or acquires an owner.
func TestInstalledRelayGenesisHostSocketHelper(t *testing.T) {
	if os.Getenv("PAWTALK_TEST_INSTALLED_RELAY_GENESIS") != "1" {
		t.Skip("requires an installed, stopped Server volume and pinned Host")
	}
	if os.Getpid() != 1 || os.Geteuid() != relayComposeServerID || os.Getegid() != relayComposeServerID {
		t.Fatal("genesis helper must be container PID 1 and Server UID/GID")
	}
	binding, operation, present, err := configuredStandaloneRelayIdentity()
	if err != nil || !present || operation == "" {
		t.Fatalf("missing exact installed Host genesis binding: %v", err)
	}
	transport, secret, err := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
	if err != nil {
		t.Fatalf("open read-only Host socket: %v", err)
	}
	defer clear(secret[:])
	path := filepath.Join(stateDir(), membershipDatabaseFile)
	migration, err := openStandaloneMigrationStore(path)
	if err != nil || migration == nil || !migration.active {
		t.Fatalf("installed protected migration checkpoint is unavailable: %v", err)
	}
	archive := migration.archiveSHA256
	if err := migration.db.Close(); err != nil {
		t.Fatalf("close migration checkpoint reader: %v", err)
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		t.Fatalf("open installed Community database: %v", err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	runtime, err := openProtectedRuntime(ctx, &membershipStore{db: db, now: time.Now}, stateDir(), archive)
	if err != nil {
		t.Fatalf("verify installed protected runtime: %v", err)
	}
	store := runtime.store
	if err := verifyOrInitializeRelayStartup(ctx, store, binding, operation, secret, time.Now,
		transport.observe, transport.genesis); err != nil {
		t.Fatalf("Host-authorized SQL F genesis: %v", err)
	}
	head, err := startupRelayAuthority(store, binding).readStartupHead(ctx)
	if err != nil || head.Revision != 1 || head.Operation != operation {
		t.Fatalf("genesis did not commit the exact Host operation: %#v, %v", head, err)
	}
}
