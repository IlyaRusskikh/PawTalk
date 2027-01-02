package relaypolicy

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestFriendDecisionGenesisRosterProofIsImmutableWithoutEventRef(t *testing.T) {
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
	defer tx.Rollback()
	if err := InstallFriendDecisionRosterPinsSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	profileID, head := strings.Repeat("c", 64), strings.Repeat("d", 64)
	if err := StoreFriendDecisionRosterProof(ctx, tx, scope, profileID, head, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := StoreFriendDecisionRosterProof(ctx, tx, scope, profileID, head, `{}`); err != nil {
		t.Fatal("exact retry", err)
	}
	if err := StoreFriendDecisionRosterProof(ctx, tx, scope, profileID, head, `{"different":true}`); err == nil {
		t.Fatal("same head replaced signed proof")
	}
	var pinCount, refCount int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM relay_friend_decision_roster_pins`).Scan(&pinCount); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM relay_friend_decision_roster_refs`).Scan(&refCount); err != nil {
		t.Fatal(err)
	}
	if pinCount != 1 || refCount != 0 {
		t.Fatalf("genesis pin/reference count = %d/%d", pinCount, refCount)
	}
}
