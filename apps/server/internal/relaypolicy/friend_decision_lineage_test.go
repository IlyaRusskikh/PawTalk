package relaypolicy

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestFriendDecisionLineageRequiresExactSameTransactionHandoff(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	setup, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, install := range []func(context.Context, *sql.Tx) error{
		InstallFriendDecisionHeadSchema, InstallFriendDecisionEventFenceSchema,
		InstallFriendDecisionRosterPinsSchema, InstallFriendDecisionLineageSchema,
	} {
		if err := install(ctx, setup); err != nil {
			t.Fatal(err)
		}
	}
	if err := InstallFriendDecisionEvidenceBudget(ctx, setup, scope,
		DeviceMailboxBudgetSplitApproval{AuthorityEvidenceBytes: 10000,
			DecisionDigest: strings.Repeat("c", 64)}); err != nil {
		t.Fatal(err)
	}
	current := FriendDecisionHead{RequesterID: strings.Repeat("1", 64),
		RequestID: strings.Repeat("2", 64), RequestDigest: strings.Repeat("3", 64),
		RecipientID: strings.Repeat("4", 64), CurrentDeviceID: strings.Repeat("5", 64),
		Epoch: 1, HeadDigest: strings.Repeat("6", 64), Phase: "ACTIVE"}
	if err := InsertFriendDecisionGenesis(ctx, setup, scope, current); err != nil {
		t.Fatal(err)
	}
	if err := setup.Commit(); err != nil {
		t.Fatal(err)
	}
	intent := `{"version":2,"originProtocol":7}`
	ack := `{"version":2,"originProtocol":7,"kind":"handoff-ack"}`
	confirm := `{"version":2,"originProtocol":7,"kind":"confirm"}`
	edge := FriendDecisionLineage{RequesterID: current.RequesterID, RequestID: current.RequestID,
		RequestDigest: current.RequestDigest, RecipientID: current.RecipientID,
		FromEpoch: 1, ToEpoch: 2, PredecessorHead: current.HeadDigest,
		SuccessorHead: decisionProofSHA(confirm), OriginProtocol: 7, PredecessorProtocol: 6,
		TransferDigest: decisionProofSHA(intent), RequesterAckDigest: decisionProofSHA(ack),
		ConfirmationDigest: decisionProofSHA(confirm), RosterHead: strings.Repeat("7", 64),
		IntentJSON: intent, RequesterAckJSON: ack, ConfirmationJSON: confirm}
	edge.ProofDigest = edge.proofDigest(scope)
	wrong := edge
	wrong.RosterHead = strings.Repeat("8", 64)
	if err := InsertFriendDecisionLineage(ctx, setup, scope, wrong); err == nil {
		t.Fatal("closed setup transaction admitted lineage")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := BeginFriendDecisionTransfer(ctx, tx, scope, current, edge.TransferDigest); err != nil {
		t.Fatal(err)
	}
	current.Phase, current.PendingDigest = "TRANSFERRING", edge.TransferDigest
	if err := RecordFriendDecisionAck(ctx, tx, scope, current, edge.RequesterAckDigest); err != nil {
		t.Fatal(err)
	}
	current.AckDigest = edge.RequesterAckDigest
	if err := ConfirmFriendDecisionTransfer(ctx, tx, scope, current,
		strings.Repeat("9", 64), edge.SuccessorHead); err == nil {
		t.Fatal("head moved without append-only lineage")
	}
	if err := InsertFriendDecisionLineage(ctx, tx, scope, wrong); err == nil {
		t.Fatal("modified roster head accepted with stale proof digest")
	}
	if err := InsertFriendDecisionLineage(ctx, tx, scope, edge); err != nil {
		t.Fatal(err)
	}
	if err := InsertFriendDecisionLineage(ctx, tx, scope, edge); err != nil {
		t.Fatal("exact retry denied", err)
	}
	if err := ConfirmFriendDecisionTransfer(ctx, tx, scope, current,
		strings.Repeat("9", 64), edge.SuccessorHead); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	retry, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := InsertFriendDecisionLineage(ctx, retry, scope, edge); err != nil {
		t.Fatal("confirmed exact retry denied", err)
	}
	changed := edge
	changed.RosterHead = strings.Repeat("8", 64)
	changed.ProofDigest = changed.proofDigest(scope)
	if err := InsertFriendDecisionLineage(ctx, retry, scope, changed); err == nil {
		t.Fatal("changed lineage retry accepted")
	}
	_ = retry.Rollback()
	var used int64
	if err := db.QueryRowContext(ctx, `SELECT used_bytes FROM relay_friend_decision_evidence_budget`).Scan(&used); err != nil || used != int64(len(intent)+len(ack)+len(confirm)+512) {
		t.Fatal("lineage charged more than once", err, used)
	}
	if _, err := db.ExecContext(ctx, `UPDATE relay_friend_decision_lineage SET successor_head=?`,
		strings.Repeat("0", 64)); err == nil {
		t.Fatal("append-only lineage mutated")
	}
}
