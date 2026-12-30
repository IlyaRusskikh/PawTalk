package relaypolicy

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestFriendDecisionHeadCASAndTerminalTombstone(t *testing.T) {
	db := newGrantTestDB(t)
	ctx := t.Context()
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	head := FriendDecisionHead{RequesterID: strings.Repeat("1", 64), RequestID: strings.Repeat("2", 64),
		RequestDigest: strings.Repeat("3", 64), RecipientID: strings.Repeat("4", 64),
		CurrentDeviceID: strings.Repeat("5", 64), Epoch: 1, HeadDigest: strings.Repeat("6", 64), Phase: "ACTIVE"}
	run := func(apply func(*sql.Tx) error) error {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := apply(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := run(func(tx *sql.Tx) error {
		if err := InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
			return err
		}
		return InsertFriendDecisionGenesis(ctx, tx, scope, head)
	}); err != nil {
		t.Fatal(err)
	}
	begin := func(value FriendDecisionHead, intent string) error {
		return run(func(tx *sql.Tx) error { return BeginFriendDecisionTransfer(ctx, tx, scope, value, intent) })
	}
	intent := strings.Repeat("7", 64)
	if err := begin(head, intent); err != nil {
		t.Fatal(err)
	}
	if err := begin(head, intent); !errors.Is(err, ErrFriendDecisionHeadDenied) {
		t.Fatalf("duplicate transfer reopened head: %v", err)
	}
	if err := run(func(tx *sql.Tx) error {
		return CloseFriendDecisionHead(ctx, tx, scope, head, strings.Repeat("8", 64), 100)
	}); !errors.Is(err, ErrFriendDecisionHeadDenied) {
		t.Fatalf("old holder closed transferring head: %v", err)
	}
	head.Phase, head.PendingDigest = "TRANSFERRING", intent
	ack := strings.Repeat("9", 64)
	if err := run(func(tx *sql.Tx) error { return RecordFriendDecisionAck(ctx, tx, scope, head, ack) }); err != nil {
		t.Fatal(err)
	}
	head.AckDigest = ack
	if err := run(func(tx *sql.Tx) error {
		return ConfirmFriendDecisionTransfer(ctx, tx, scope, head, strings.Repeat("a", 64), strings.Repeat("b", 64))
	}); err != nil {
		t.Fatal(err)
	}
	if err := begin(head, strings.Repeat("c", 64)); !errors.Is(err, ErrFriendDecisionHeadDenied) {
		t.Fatalf("previous holder regained authority: %v", err)
	}
	head.CurrentDeviceID, head.Epoch, head.HeadDigest = strings.Repeat("a", 64), 2, strings.Repeat("b", 64)
	head.Phase, head.PendingDigest, head.AckDigest = "ACTIVE", "", ""
	if err := run(func(tx *sql.Tx) error {
		return CloseFriendDecisionHead(ctx, tx, scope, head, strings.Repeat("d", 64), 100)
	}); err != nil {
		t.Fatal(err)
	}
	if err := begin(head, strings.Repeat("e", 64)); !errors.Is(err, ErrFriendDecisionHeadDenied) {
		t.Fatalf("terminal tombstone reopened: %v", err)
	}
}

func TestFriendDecisionPendingCommitmentCannotBeReplaced(t *testing.T) {
	db := newGrantTestDB(t)
	ctx := t.Context()
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	head := FriendDecisionHead{RequesterID: strings.Repeat("1", 64), RequestID: strings.Repeat("2", 64),
		RequestDigest: strings.Repeat("3", 64), RecipientID: strings.Repeat("4", 64),
		CurrentDeviceID: strings.Repeat("5", 64), HeadDigest: strings.Repeat("6", 64), Phase: "PENDING"}
	commitment := `{"version":1,"requestId":"` + head.RequestID + `"}`
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := InsertFriendDecisionPending(ctx, tx, scope, head, commitment); err != nil {
		t.Fatal(err)
	}
	stored, raw, err := ReadFriendDecisionCommitment(ctx, tx, scope, head.RequesterID, head.RequestID)
	if err != nil || raw != commitment || stored != head {
		t.Fatalf("pending read: %+v %q %v", stored, raw, err)
	}
	if err := InsertFriendDecisionPending(ctx, tx, scope, head, commitment); err == nil {
		t.Fatalf("duplicate replaced pending head: %v", err)
	}
	genesis := strings.Repeat("7", 64)
	if err := ConfirmFriendDecisionGenesis(ctx, tx, scope, head, genesis); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmFriendDecisionGenesis(ctx, tx, scope, head, genesis); !errors.Is(err, ErrFriendDecisionHeadDenied) {
		t.Fatalf("duplicate genesis replaced head: %v", err)
	}
	if err := BeginFriendDecisionTransfer(ctx, tx, scope, head, strings.Repeat("8", 64)); !errors.Is(err, ErrFriendDecisionHeadDenied) {
		t.Fatalf("pending holder transferred active head: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_decision_heads SET commitment_json='bad'
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?`,
		scope.RelayID, scope.GenerationID, head.RequesterID, head.RequestID); err != nil {
		t.Fatal(err)
	}
	_, _, err = ReadFriendDecisionCommitment(ctx, tx, scope, head.RequesterID, head.RequestID)
	if !errors.Is(err, ErrFriendDecisionHeadDenied) {
		t.Fatalf("corrupt proof accepted: %v", err)
	}
}
