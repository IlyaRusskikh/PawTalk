package main

import (
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDecisionHeadV5StoppedMigrationAndDowngradeFence(t *testing.T) {
	ctx := t.Context()
	publisher, _, host, fixture := newDirectConsentPublisherFixture(t)
	previous := host.confirmed
	tx := fixture.tx(t)
	v4Plan, err := publisher.gate.authority.planRelayPreacceptMigration(ctx, tx, previous, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := publisher.gate.authority.commitPreparedRelayPreacceptMigration(ctx, previous, v4Plan); err != nil {
		t.Fatal(err)
	}
	host.confirmed = v4Plan
	v4 := publisher.gate.authority
	v4.protocol = 4
	tx = fixture.tx(t)
	v5Plan, err := v4.planRelayDecisionHeadMigration(ctx, tx, v4Plan, strings.Repeat("e", 64))
	if err != nil {
		t.Fatal(err)
	}
	var schema int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil || schema != 2 {
		t.Fatal("read-only plan changed schema", err, schema)
	}
	if present, err := relayFriendDecisionHeadTablePresent(ctx, tx); err != nil || present {
		t.Fatal("plan created ledger", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	wrong := v5Plan
	wrong.Digest = strings.Repeat("f", 64)
	if err := v4.commitPreparedRelayDecisionHeadMigration(ctx, v4Plan, wrong); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("unprepared digest committed: %v", err)
	}
	if err := v4.commitPreparedRelayDecisionHeadMigration(ctx, v4Plan, v5Plan); err != nil {
		t.Fatal(err)
	}
	if err := v4.commitPreparedRelayDecisionHeadMigration(ctx, v4Plan, v5Plan); err != nil {
		t.Fatal("exact response retry", err)
	}
	tx = fixture.tx(t)
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := v4.current(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("v4 opened v5 ledger: %v", err)
	}
	v3 := v4
	v3.protocol = 3
	if _, err := v3.current(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("v3 opened v5 ledger: %v", err)
	}
	v5 := v4
	v5.protocol = 5
	if head, err := v5.current(ctx, tx); err != nil || head != v5Plan {
		t.Fatalf("v5 head: %+v %v", head, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	tx = fixture.tx(t)
	if _, err := v4.planRelayDecisionHeadMigration(ctx, tx, v4Plan, strings.Repeat("e", 64)); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("old plan accepted after commit: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	// An unauthorized row change cannot become a fresh decision after restore.
	tx = fixture.tx(t)
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_heads
		(relay_id,generation_id,requester_id,request_id,request_digest,recipient_id,current_device_id,epoch,head_digest,phase)
		VALUES (?,?,?,?,?,?,?,?,?,'ACTIVE')`, fixture.scope.RelayID, fixture.scope.GenerationID,
		strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64),
		strings.Repeat("5", 64), 1, strings.Repeat("6", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := v5.current(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("unprepared head accepted: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayDecisionHeadV5GenesisHasIndependentDigest(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	operation := strings.Repeat("c", 64)
	v4, err := planRelayGenesisWithSeedProtocol(t.Context(), scope, operation, nil, 4)
	if err != nil {
		t.Fatal(err)
	}
	v5, err := planRelayGenesisWithSeedProtocol(t.Context(), scope, operation, nil, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !v5.valid() || v5.Revision != 1 || v5.Operation != operation || v5.Digest == v4.Digest {
		t.Fatal("v5 genesis reused the old authority domain")
	}
}
