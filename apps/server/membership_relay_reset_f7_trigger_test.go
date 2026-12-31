package main

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
	"pawtalk/server/internal/relaypolicy"
)

func TestF7ResetWriteBoundaryAllowsOnlyExactSchemaFiveTriggers(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE relay_policy_schema(id INTEGER PRIMARY KEY,version INTEGER NOT NULL) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_policy_schema(id,version) VALUES(1,5)`); err != nil {
		t.Fatal(err)
	}
	for _, install := range []func(context.Context, *sql.Tx) error{
		relaypolicy.InstallFriendDecisionHeadSchema,
		relaypolicy.InstallFriendDecisionEventFenceSchema,
		relaypolicy.InstallFriendDecisionRosterPinsSchema,
		relaypolicy.InstallFriendDecisionLineageSchema,
	} {
		if err := install(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64),
		GenerationID: strings.Repeat("b", 64)}
	if err := relaypolicy.InstallFriendDecisionEvidenceBudget(ctx, tx, scope,
		relaypolicy.DeviceMailboxBudgetSplitApproval{AuthorityEvidenceBytes: 0,
			DecisionDigest: strings.Repeat("c", 64)}); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		t.Fatal("exact installed schema5 triggers rejected", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TRIGGER foreign_f7 BEFORE INSERT ON relay_friend_decision_heads BEGIN SELECT RAISE(ABORT,'foreign'); END`); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelayResetWriteBoundary(ctx, tx); err == nil {
		t.Fatal("foreign trigger accepted")
	}
	if _, err := tx.ExecContext(ctx, `DROP TRIGGER foreign_f7`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TRIGGER relay_friend_lineage_required`); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelayResetWriteBoundary(ctx, tx); err == nil {
		t.Fatal("missing lineage CAS trigger accepted")
	}
	if _, err := tx.ExecContext(ctx, `CREATE TRIGGER relay_friend_lineage_required
		BEFORE UPDATE OF epoch,head_digest ON relay_friend_decision_heads BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelayResetWriteBoundary(ctx, tx); err == nil {
		t.Fatal("changed same-name lineage trigger accepted")
	}
	_ = tx.Rollback()
}
