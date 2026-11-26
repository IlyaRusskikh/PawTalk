package main

import (
	"errors"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelaySignalIdentitySchemaRequiresProvisioning(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	tx := fixture.tx(t)
	defer tx.Rollback()
	ctx := t.Context()
	if _, err := tx.ExecContext(ctx, "DROP TABLE main.relay_signal_identities"); err != nil {
		t.Fatal(err)
	}
	if err := requireRelaySignalIdentitySchema(ctx, tx); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("old schema = %v", err)
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := requireRelaySignalIdentitySchema(ctx, tx); err != nil {
		t.Fatalf("prepared schema = %v", err)
	}
}
