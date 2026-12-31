package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func testFriendFenceEvidence(t *testing.T, receipts ...string) (string, string) {
	t.Helper()
	holders := make([]friendDecisionFenceStoredHolder, len(receipts))
	for i, receipt := range receipts {
		if receipt == "" {
			receipt = "null"
		}
		holders[i] = friendDecisionFenceStoredHolder{
			DeviceID: strings.Repeat(string(rune('a'+i)), 64), DeviceKey: "test-key",
			Receipt: json.RawMessage(receipt),
		}
	}
	evidence, err := json.Marshal(friendDecisionFenceStoredEvidence{Version: 1,
		RequesterCommitment: json.RawMessage(`{"version":1}`),
		DecisionChain:       json.RawMessage(`{"version":1}`), Holders: holders})
	if err != nil {
		t.Fatal(err)
	}
	nonNull := make([]json.RawMessage, 0, len(receipts))
	for _, holder := range holders {
		if string(holder.Receipt) != "null" {
			nonNull = append(nonNull, holder.Receipt)
		}
	}
	data, err := json.Marshal(nonNull)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append([]byte("pawtalk-friends-preaccept-event-fence-partial-receipts-v1\x00"), data...))
	return string(evidence), hex.EncodeToString(sum[:])
}

func TestFriendDecisionEventFenceMonotoneCAS(t *testing.T) {
	ctx := t.Context()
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
	if err := InstallFriendDecisionEventFenceSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	emptyEvidence, emptyRoot := testFriendFenceEvidence(t, "", "")
	fence := FriendDecisionEventFence{
		RequesterID: strings.Repeat("1", 64), RequestID: strings.Repeat("2", 64), EventDigest: strings.Repeat("3", 64),
		RequesterDeviceID: strings.Repeat("4", 64), RecipientID: strings.Repeat("5", 64), RequestDigest: strings.Repeat("6", 64),
		DecisionHeadDigest: strings.Repeat("7", 64), DecisionOriginProtocol: 6,
		PredecessorHeadDigest: strings.Repeat("8", 64), DecisionEpoch: 1,
		AudienceDigest: strings.Repeat("9", 64), ScopeDigest: strings.Repeat("c", 64), AudienceCount: 2,
		Phase: "PENDING", ReceiptsRoot: emptyRoot, EvidenceJSON: emptyEvidence,
	}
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
	if err := apply(func(tx *sql.Tx) error { return InsertFriendDecisionEventFence(ctx, tx, scope, fence) }); err == nil {
		t.Fatal("duplicate opaque event accepted")
	}
	first := fence
	first.EvidenceJSON, first.ReceiptsRoot = testFriendFenceEvidence(t, `{"version":1}`, "")
	first.ReceiptCount = 1
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, fence, first) }); err != nil {
		t.Fatal(err)
	}
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, fence, first) }); !errors.Is(err, ErrFriendDecisionEventFenceDenied) {
		t.Fatalf("stale receipt CAS accepted: %v", err)
	}
	decreased := first
	decreased.ReceiptCount, decreased.ReceiptsRoot = 0, EmptyFriendDecisionEventReceiptsRoot
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, first, decreased) }); err == nil {
		t.Fatal("receipt rollback accepted")
	}
	second := first
	second.EvidenceJSON, second.ReceiptsRoot = testFriendFenceEvidence(t, `{"version":1}`, `{"version":2}`)
	second.ReceiptCount = 2
	replaced := second
	replaced.EvidenceJSON, replaced.ReceiptsRoot = testFriendFenceEvidence(t, `{"version":99}`, `{"version":2}`)
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, first, replaced) }); err == nil {
		t.Fatal("previous signed receipt replacement accepted")
	}
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, first, second) }); err != nil {
		t.Fatal(err)
	}
	complete := second
	complete.Phase, complete.CommittedAtMS = "COMPLETE", 1800000000000
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, second, complete) }); err != nil {
		t.Fatal(err)
	}
	closed := complete
	closed.Phase, closed.CommittedAtMS = "CLOSED", complete.CommittedAtMS+1
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, complete, closed) }); err != nil {
		t.Fatal(err)
	}
	if err := apply(func(tx *sql.Tx) error { return AdvanceFriendDecisionEventFence(ctx, tx, scope, closed, complete) }); err == nil {
		t.Fatal("terminal tombstone reopened")
	}
	if err := apply(func(tx *sql.Tx) error {
		stored, err := ReadFriendDecisionEventFence(ctx, tx, scope, fence.RequesterID,
			fence.RequestID, fence.EventDigest)
		if err != nil || stored != closed {
			t.Fatal("exact protected fence read failed", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestFriendDecisionEventFenceClosePendingWithoutReceipts(t *testing.T) {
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
	if err := InstallFriendDecisionEventFenceSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	emptyEvidence, emptyRoot := testFriendFenceEvidence(t, "")
	fence := FriendDecisionEventFence{RequesterID: strings.Repeat("1", 64), RequestID: strings.Repeat("2", 64),
		EventDigest: strings.Repeat("3", 64), RequesterDeviceID: strings.Repeat("4", 64),
		RecipientID: strings.Repeat("5", 64), RequestDigest: strings.Repeat("6", 64),
		DecisionHeadDigest: strings.Repeat("7", 64), DecisionOriginProtocol: 7,
		DecisionEpoch: 1, AudienceDigest: strings.Repeat("8", 64), ScopeDigest: strings.Repeat("9", 64),
		AudienceCount: 1, Phase: "PENDING", ReceiptsRoot: emptyRoot, EvidenceJSON: emptyEvidence}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := InsertFriendDecisionEventFence(ctx, tx, scope, fence); err != nil {
		t.Fatal(err)
	}
	closed := fence
	closed.Phase, closed.CommittedAtMS = "CLOSED", 1800000000000
	if err := AdvanceFriendDecisionEventFence(ctx, tx, scope, fence, closed); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
