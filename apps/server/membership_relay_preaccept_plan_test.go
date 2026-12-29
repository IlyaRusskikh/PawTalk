package main

import (
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayPreacceptStoppedPlanMatchesSchemaMigrationWithoutWriting(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128}
	prior := testRelayAuthorityGenesis(t, fixture, authority)
	op := strings.Repeat("b", 64)
	tx := fixture.tx(t)
	planned, err := authority.planRelayPreacceptMigration(t.Context(), tx, prior, op)
	if err != nil || planned.Revision != prior.Revision+1 || planned.Operation != op {
		t.Fatalf("preaccept plan: %+v, %v", planned, err)
	}
	if _, err := authority.planRelayPreacceptMigration(t.Context(), tx, prior, prior.Operation); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("reused operation accepted: %v", err)
	}
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	digest, err := authority.authorityDigestForProtocol(t.Context(), tx, 4)
	if err != nil || digest != planned.Digest {
		t.Fatalf("committed v4 projection differs from stopped plan: %q, %v; want %q", digest, err, planned.Digest)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, prior, nil)
	check := fixture.tx(t)
	defer check.Rollback()
	if opaque, err := relayOpaqueAuthorityTables(t.Context(), check); err != nil || opaque {
		t.Fatalf("read-only plan created preaccept tables: %v, %v", opaque, err)
	}
}
