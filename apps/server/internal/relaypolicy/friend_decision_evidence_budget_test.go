package relaypolicy

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestFriendDecisionEvidenceBudgetChargesOnlyNewPinnedBytes(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	setup := func(limit int64) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := InstallFriendDecisionEventFenceSchema(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if err := InstallFriendDecisionRosterPinsSchema(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if err := InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if err := InstallFriendDecisionLineageSchema(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if err := InstallFriendDecisionEvidenceBudget(ctx, tx, scope,
			DeviceMailboxBudgetSplitApproval{AuthorityEvidenceBytes: limit,
				DecisionDigest: strings.Repeat("c", 64)}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	setup(4096)
	evidence, root := testFriendFenceEvidence(t, "")
	fence := FriendDecisionEventFence{RequesterID: strings.Repeat("1", 64),
		RequestID: strings.Repeat("2", 64), EventDigest: strings.Repeat("3", 64),
		RequesterDeviceID: strings.Repeat("4", 64), RecipientID: strings.Repeat("5", 64),
		RequestDigest: strings.Repeat("6", 64), DecisionHeadDigest: strings.Repeat("7", 64),
		DecisionOriginProtocol: 6, DecisionEpoch: 1, AudienceDigest: strings.Repeat("8", 64),
		ScopeDigest: strings.Repeat("9", 64), AudienceCount: 1, Phase: "PENDING",
		ReceiptsRoot: root, EvidenceJSON: evidence}
	apply := func(work func(*sql.Tx) error) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := work(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := apply(func(tx *sql.Tx) error { return InsertFriendDecisionEventFence(ctx, tx, scope, fence) }); err != nil {
		t.Fatal(err)
	}
	var used int64
	readUsed := func() int64 {
		if err := db.QueryRow(`SELECT used_bytes FROM relay_friend_decision_evidence_budget`).Scan(&used); err != nil {
			t.Fatal(err)
		}
		return used
	}
	if got := readUsed(); got != int64(len(evidence))+friendDecisionEvidenceRowCharge {
		t.Fatal("fence charge", got)
	}
	pin := FriendDecisionRosterPin{RequesterID: fence.RequesterID, RequestID: fence.RequestID,
		EventDigest: fence.EventDigest, ProfileID: fence.RecipientID,
		DeviceID: strings.Repeat("d", 64), DeviceKey: "key", RosterHead: strings.Repeat("e", 64),
		RosterProofJSON: `{"version":2}`, OriginProtocol: 6, DecisionEpoch: 1}
	if err := apply(func(tx *sql.Tx) error { return InsertFriendDecisionRosterPin(ctx, tx, scope, pin) }); err != nil {
		t.Fatal(err)
	}
	first := readUsed()
	want := int64(len(evidence)+len(pin.RosterProofJSON)+len(pin.DeviceKey)) + 3*friendDecisionEvidenceRowCharge
	if first != want {
		t.Fatalf("new proof/reference charge %d != %d", first, want)
	}
	pin.EventDigest = strings.Repeat("f", 64)
	if err := apply(func(tx *sql.Tx) error { return InsertFriendDecisionRosterPin(ctx, tx, scope, pin) }); err != nil {
		t.Fatal(err)
	}
	if got := readUsed(); got != first+int64(len(pin.DeviceKey))+friendDecisionEvidenceRowCharge {
		t.Fatal("shared signed roster charged twice", got)
	}
	pin.RosterProofJSON = `{"version":3}`
	pin.EventDigest = strings.Repeat("0", 64)
	if err := apply(func(tx *sql.Tx) error { return InsertFriendDecisionRosterPin(ctx, tx, scope, pin) }); err == nil {
		t.Fatal("changed signed roster proof accepted")
	}
	if readUsed() != first+int64(len(pin.DeviceKey))+friendDecisionEvidenceRowCharge {
		t.Fatal("rejected pin changed durable charge")
	}
	current := readUsed()
	if _, err := db.Exec(`UPDATE relay_friend_decision_evidence_budget SET max_bytes=?`, current+1); err != nil {
		t.Fatal(err)
	}
	other := fence
	other.EventDigest = strings.Repeat("0", 64)
	if err := apply(func(tx *sql.Tx) error { return InsertFriendDecisionEventFence(ctx, tx, scope, other) }); err == nil {
		t.Fatal("evidence admitted beyond Host allowance")
	}
	if readUsed() != current {
		t.Fatal("failed admission consumed durable budget")
	}
}

func TestFriendDecisionEvidenceZeroApprovalClosesAdmission(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallFriendDecisionEventFenceSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := InstallFriendDecisionRosterPinsSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := InstallFriendDecisionLineageSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := InstallFriendDecisionEvidenceBudget(ctx, tx, scope,
		DeviceMailboxBudgetSplitApproval{DecisionDigest: strings.Repeat("c", 64)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	evidence, root := testFriendFenceEvidence(t, "")
	fence := FriendDecisionEventFence{RequesterID: strings.Repeat("1", 64),
		RequestID: strings.Repeat("2", 64), EventDigest: strings.Repeat("3", 64),
		RequesterDeviceID: strings.Repeat("4", 64), RecipientID: strings.Repeat("5", 64),
		RequestDigest: strings.Repeat("6", 64), DecisionHeadDigest: strings.Repeat("7", 64),
		DecisionOriginProtocol: 6, DecisionEpoch: 1, AudienceDigest: strings.Repeat("8", 64),
		ScopeDigest: strings.Repeat("9", 64), AudienceCount: 1, Phase: "PENDING",
		ReceiptsRoot: root, EvidenceJSON: evidence}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := InsertFriendDecisionEventFence(ctx, tx, scope, fence); err == nil {
		t.Fatal("zero Host evidence allowance admitted event")
	}
}
