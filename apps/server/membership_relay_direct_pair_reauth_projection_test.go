package main

import (
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relayreauth"
)

func TestRelayDirectPairReauthorizationProjectionAndReset(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	ctx := t.Context()
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	tx := fixture.tx(t)
	defer tx.Rollback()
	digest := func() string {
		t.Helper()
		value, err := authority.authorityDigest(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	baseline := digest()
	if _, err := tx.ExecContext(ctx, relayreauth.Schema); err != nil {
		t.Fatal(err)
	}
	if got := digest(); got != baseline {
		t.Fatal("empty prototype ledger changed the existing authority head")
	}
	key := func(c string) string { return strings.Repeat(c, 64) }
	_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_direct_pair_predecessors
		(relay_id,generation_id,first_profile,first_device,second_profile,second_device,
		consent_digest,consent_fence,offer_digest,first_revision,second_revision,
		first_grant,second_grant,first_roster,second_roster,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		"alice", "a1", "bob", "b1", key("a"), 4, key("b"), 7, 9,
		key("c"), key("d"), key("e"), key("f"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	predecessor := digest()
	if predecessor == baseline {
		t.Fatal("retained predecessor was omitted from the authority head")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_direct_pair_reauthorizations
		(relay_id,generation_id,operation_id,first_profile,first_device,second_profile,second_device,
		predecessor_digest,predecessor_fence,first_revision,second_revision,
		first_grant,second_grant,first_roster,second_roster,scope,policy_digest,challenge,
		terms_digest,challenge_expires_at_ms,lease_expires_at_ms,confirmations,status,committed_digest)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,'pending','')`, fixture.scope.RelayID, fixture.scope.GenerationID,
		key("1"), "alice", "a1", "bob", "b1", key("a"), 4, 7, 9,
		key("c"), key("d"), key("e"), key("f"), "direct-text", key("4"), key("5"),
		key("2"), 1200, 2000)
	if err != nil {
		t.Fatal(err)
	}
	pending := digest()
	if pending == predecessor {
		t.Fatal("pending operation was omitted from the authority head")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_direct_pair_reauthorizations
		SET policy_digest=? WHERE operation_id=?`, key("6"), key("1")); err != nil {
		t.Fatal(err)
	}
	if digest() == pending {
		t.Fatal("operation policy was omitted from the authority head")
	}
	pending = digest()
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_direct_pair_reauthorizations
		SET confirmations=3,status='committed',committed_digest=? WHERE operation_id=?`, key("3"), key("1")); err != nil {
		t.Fatal(err)
	}
	if digest() == pending {
		t.Fatal("committed result was omitted from the authority head")
	}
	if err := requireEmptyRelayResetTables(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("populated reauthorization ledger passed empty reset check: %v", err)
	}
	if err := clearPreviousRelayState(ctx, tx, fixture.scope); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{relayDirectPairPredecessorTable, relayDirectPairReauthTable} {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main."+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s retained rows after reset: %d, %v", table, count, err)
		}
	}
}

func TestRelayDirectPairReauthorizationPartialSchemaDenied(t *testing.T) {
	fixture := newRelayDirectRouteTestFixture(t)
	ctx := t.Context()
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	tx := fixture.tx(t)
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, relayreauth.Schema); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE main.relay_direct_pair_reauthorizations`); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.authorityDigest(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("partial reauthorization schema accepted: %v", err)
	}
}
