package main

import (
	"context"
	"database/sql"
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

func TestRelayPreacceptV4AuthorityPlansAndCommitsExactSuccessor(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	v3 := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128}
	prior := testRelayAuthorityGenesis(t, fixture, v3)
	migration := strings.Repeat("b", 64)
	tx := fixture.tx(t)
	planned, err := v3.planRelayPreacceptMigration(t.Context(), tx, prior, migration)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if digest, err := v3.authorityDigestForProtocol(t.Context(), tx, 4); err != nil || digest != planned.Digest {
		t.Fatalf("migration successor mismatch: %q, %v", digest, err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		planned.Revision, planned.Operation, planned.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityCurrent(t, fixture, v3, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	v4 := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128, protocol: 4}
	expectRelayAuthorityCurrent(t, fixture, v4, planned, nil)
	binding := relayHostBinding{Project: "pawtalk-000000000001", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("d", 32)}
	selected, err := selectStartupRelayAuthority(t.Context(), fixture.store, binding)
	if err != nil || selected.protocol != 4 {
		t.Fatalf("startup selected protocol %d for the committed v4 ledger", selected.protocol)
	}
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_opaque_capabilities
			(relay_id,generation_id,secret_digest,request_id,sender_id,sender_device_id,sender_grant_id,
			 recipient_id,recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
			make([]byte, 32), "request", "sender", "sender-device", "sender-grant", "recipient", "recipient-device",
			"recipient-grant", int64(1000), int64(2000))
		return err
	}
	next, err := v4.plan(t.Context(), planned, strings.Repeat("c", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityCurrent(t, fixture, v4, planned, nil)
	if err := v4.commitPrepared(t.Context(), planned, next, mutation); err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityCurrent(t, fixture, v4, next, nil)
	if err := v4.commitPrepared(t.Context(), planned, next, mutation); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("v4 successor committed twice: %v", err)
	}
}

func TestRelayPreacceptReleaseLedgerRejectsOldV4Shape(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	install := fixture.tx(t)
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(t.Context(), install); err != nil {
		t.Fatal(err)
	}
	if _, err := install.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := install.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.db.ExecContext(t.Context(), `DROP TABLE main.relay_friend_opaque_event_released`); err != nil {
		t.Fatal(err)
	}
	// Earlier unpublished v4 had only three opaque tables. The new binary
	// must fail closed instead of creating a tombstone table at runtime.
	tx := fixture.tx(t)
	defer tx.Rollback()
	if _, err := relayOpaqueAuthorityTables(t.Context(), tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("old v4 shape accepted by Host authority: %v", err)
	}
	if err := relaypolicy.EnsureSchema(t.Context(), tx); err == nil {
		t.Fatal("old v4 shape accepted by relay policy")
	}
}

func TestRelayPreacceptStoppedCommitIsAtomicAndIdempotent(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	v3 := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 128}
	prior := testRelayAuthorityGenesis(t, fixture, v3)
	tx := fixture.tx(t)
	prepared, err := v3.planRelayPreacceptMigration(t.Context(), tx, prior, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	wrong := prepared
	wrong.Digest = strings.Repeat("f", 64)
	if err := v3.commitPreparedRelayPreacceptMigration(t.Context(), prior, wrong); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("unprepared digest committed: %v", err)
	}
	expectRelayAuthorityCurrent(t, fixture, v3, prior, nil)
	if err := v3.commitPreparedRelayPreacceptMigration(t.Context(), prior, prepared); err != nil {
		t.Fatal(err)
	}
	if err := v3.commitPreparedRelayPreacceptMigration(t.Context(), prior, prepared); err != nil {
		t.Fatalf("lost-response retry of exact stopped commit: %v", err)
	}
	v4 := v3
	v4.protocol = 4
	expectRelayAuthorityCurrent(t, fixture, v4, prepared, nil)
	expectRelayAuthorityCurrent(t, fixture, v3, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	if err := v3.commitPreparedRelayPreacceptMigration(t.Context(), prior, wrong); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("different successor reused completed migration: %v", err)
	}
}
