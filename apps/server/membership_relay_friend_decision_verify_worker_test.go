//go:build linux || windows

package main

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionVerifyWorkerRequiresPinnedV5ProjectionAndExactRequest(t *testing.T) {
	ctx := t.Context()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	authority := fixture.gate.authority
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	v4, err := authority.planRelayPreacceptMigration(ctx, tx, fixture.initial, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if err := authority.commitPreparedRelayPreacceptMigration(ctx, fixture.initial, v4); err != nil {
		t.Fatal(err)
	}
	authority.protocol = 4
	tx, err = authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	v5, err := authority.planRelayDecisionHeadMigration(ctx, tx, v4, strings.Repeat("e", 64))
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if err := authority.commitPreparedRelayDecisionHeadMigration(ctx, v4, v5); err != nil {
		t.Fatal(err)
	}
	authority.protocol = 5
	requester := strings.Repeat("1", 64)
	requestID := strings.Repeat("2", 64)
	requestDigest := strings.Repeat("3", 64)
	decision := relaypolicy.FriendDecisionHead{RequesterID: requester, RequestID: requestID,
		RequestDigest: requestDigest, RecipientID: strings.Repeat("4", 64),
		CurrentDeviceID: strings.Repeat("5", 64), HeadDigest: strings.Repeat("6", 64), Phase: "PENDING"}
	tx, err = authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InsertFriendDecisionPending(ctx, tx, fixture.scope, decision, `{}`); err != nil {
		t.Fatal(err)
	}
	digest, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	current := relayHostAuthorityHead{Revision: v5.Revision + 1, Operation: strings.Repeat("7", 64), Digest: digest}
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		current.Revision, current.Operation, current.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var databaseSeq int
	var databaseName, path string
	if err := authority.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&databaseSeq, &databaseName, &path); err != nil {
		t.Fatal(err)
	}
	request := friendDecisionVerifyRequest{Scope: relayCommunityAuthorityScope{Project: fixture.gate.project,
		ServerID: fixture.runtime.serverID, CutoverDigest: fixture.runtime.cutoverDigest,
		RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID}, Head: current,
		RequesterID: requester, RequestID: requestID, FriendRequestDigest: requestDigest,
		ClientNonce: strings.Repeat("8", 64), Nonce: strings.Repeat("9", 64)}
	verify := func(want bool) {
		t.Helper()
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := verifyFriendDecisionSnapshot(ctx, path, raw)
		if want && (err != nil || receipt.Schema != 1 || receipt.Head != current ||
			receipt.Decision.FriendRequestDigest != requestDigest || receipt.Decision.Phase != "PENDING" ||
			receipt.Nonce != request.Nonce || receipt.ClientNonce != request.ClientNonce) {
			t.Fatalf("verified decision rejected: %+v %v", receipt, err)
		}
		if !want && err == nil {
			t.Fatal("unverified decision accepted")
		}
	}
	verify(true)
	request.Head = v5
	verify(false)
	request.Head = current
	request.FriendRequestDigest = strings.Repeat("a", 64)
	verify(false)
	request.FriendRequestDigest = requestDigest
	request.RequestID = strings.Repeat("0", 64)
	verify(false)
	request.RequestID = requestID
	request.Scope.GenerationID = strings.Repeat("0", 64)
	verify(false)
	request.Scope.GenerationID = fixture.scope.GenerationID
	raw, _ := json.Marshal(request)
	duplicate := strings.Replace(string(raw), `"nonce":"`+request.Nonce+`"`, `"nonce":"`+request.Nonce+`","nonce":"`+request.Nonce+`"`, 1)
	if _, err := verifyFriendDecisionSnapshot(ctx, path, []byte(duplicate)); err == nil {
		t.Fatal("duplicate field accepted")
	}
	request.ClientNonce = "invalid"
	verify(false)
	request.ClientNonce = strings.Repeat("8", 64)
	if _, err := authority.db.ExecContext(ctx, `UPDATE main.relay_friend_decision_heads SET current_device_id=? WHERE requester_id=? AND request_id=?`,
		strings.Repeat("c", 64), requester, requestID); err != nil {
		t.Fatal(err)
	}
	verify(false)
}

func TestFriendDecisionVerifyWorkerV6V7V8RefuseOlderProjections(t *testing.T) {
	ctx := t.Context()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	authority := fixture.gate.authority
	predecessor := fixture.initial
	for _, step := range []struct {
		protocol  int
		operation string
	}{
		{4, "d"}, {5, "e"}, {6, "f"},
	} {
		protocol, operation := step.protocol, step.operation
		tx, err := authority.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		var next relayHostAuthorityHead
		switch protocol {
		case 4:
			next, err = authority.planRelayPreacceptMigration(ctx, tx, predecessor, strings.Repeat(operation, 64))
		case 5:
			next, err = authority.planRelayDecisionHeadMigration(ctx, tx, predecessor, strings.Repeat(operation, 64))
		case 6:
			next, err = authority.planRelaySuccessorPreKeyMigration(ctx, tx, predecessor, strings.Repeat(operation, 64))
		}
		_ = tx.Rollback()
		if err != nil {
			t.Fatal(err)
		}
		switch protocol {
		case 4:
			err = authority.commitPreparedRelayPreacceptMigration(ctx, predecessor, next)
		case 5:
			err = authority.commitPreparedRelayDecisionHeadMigration(ctx, predecessor, next)
		case 6:
			err = authority.commitPreparedRelaySuccessorPreKeyMigration(ctx, predecessor, next)
		}
		if err != nil {
			t.Fatal(err)
		}
		predecessor = next
		authority.protocol = protocol
	}
	requester, requestID, digest := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	decision := relaypolicy.FriendDecisionHead{RequesterID: requester, RequestID: requestID,
		RequestDigest: digest, RecipientID: strings.Repeat("4", 64),
		CurrentDeviceID: strings.Repeat("5", 64), HeadDigest: strings.Repeat("6", 64), Phase: "PENDING"}
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InsertFriendDecisionPending(ctx, tx, fixture.scope, decision, `{}`); err != nil {
		t.Fatal(err)
	}
	projection, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	current := relayHostAuthorityHead{Revision: predecessor.Revision + 1,
		Operation: strings.Repeat("7", 64), Digest: projection}
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		current.Revision, current.Operation, current.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var databaseSeq int
	var databaseName, path string
	if err := authority.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&databaseSeq, &databaseName, &path); err != nil {
		t.Fatal(err)
	}
	request := friendDecisionVerifyRequest{Scope: relayCommunityAuthorityScope{Project: fixture.gate.project,
		ServerID: fixture.runtime.serverID, CutoverDigest: fixture.runtime.cutoverDigest,
		RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID}, Head: current,
		RequesterID: requester, RequestID: requestID, FriendRequestDigest: digest,
		ClientNonce: strings.Repeat("8", 64), Nonce: strings.Repeat("9", 64)}
	raw, _ := json.Marshal(request)
	if receipt, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 6); err != nil ||
		receipt.Schema != 2 || receipt.Head != current || receipt.Decision.RequestID != requestID {
		t.Fatalf("F6 read denied: %+v %v", receipt, err)
	}
	if _, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 5); err == nil {
		t.Fatal("F5 worker accepted F6 projection")
	}
	request.Head = predecessor
	raw, _ = json.Marshal(request)
	if _, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 6); err == nil {
		t.Fatal("stale Host F6 head accepted")
	}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	v2Stream, err := relaypolicy.DeviceMailboxBrokerStreamV2ID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	v1Budget := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 2,
		MaxBytes: 4096, PayloadOverheadBytes: 10, MarkerBytes: 20}
	v2Budget := v1Budget
	v2Budget.StreamID = v2Stream
	tx, err = authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, fixture.scope, v1Budget); err != nil {
		t.Fatal(err)
	}
	projection, err = authority.authorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	f6Head := relayHostAuthorityHead{Revision: current.Revision + 1,
		Operation: strings.Repeat("a", 64), Digest: projection}
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		f6Head.Revision, f6Head.Operation, f6Head.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: v1Budget, NextV1: v1Budget, V2: v2Budget,
		MailboxBytes: v1Budget.MaxBytes + v2Budget.MaxBytes, QueueMaxReservations: 4,
		QueueMaxRetainedReservations: 4, QueueMaxReservedBytes: 4096,
		FirstContactBytes: 512, TotalStoreBytes: v1Budget.MaxBytes + v2Budget.MaxBytes + 512,
		AuthorityEvidenceBytes: 65536}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(fixture.scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	read, err := authority.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	f7Head, err := authority.planRelayV2BudgetMigration(ctx, read, f6Head, strings.Repeat("b", 64), approved)
	_ = read.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPreparedRelayV2BudgetMigration(ctx, f6Head, f7Head, approved); err != nil {
		t.Fatal(err)
	}
	request.Head = f7Head
	raw, _ = json.Marshal(request)
	if receipt, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 7); err != nil ||
		receipt.Schema != 3 || receipt.Head != f7Head || receipt.Decision.RequestID != requestID {
		t.Fatalf("F7 read denied: %+v %v", receipt, err)
	}
	if _, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 6); err == nil {
		t.Fatal("F6 worker accepted F7 projection")
	}
	request.Head = f6Head
	raw, _ = json.Marshal(request)
	if _, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 7); err == nil {
		t.Fatal("stale Host F7 head accepted")
	}
	authority.protocol = 7
	read, err = authority.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	f8Head, err := authority.planFriendDecisionV7LeaseMarkerMigration(ctx, read,
		f7Head, strings.Repeat("c", 64))
	_ = read.Rollback()
	if err != nil {
		t.Fatal("protocol8 stopped migration planning failed", err)
	}
	if err = authority.commitPreparedFriendDecisionV7LeaseMarkerMigration(ctx,
		f7Head, f8Head); err != nil {
		t.Fatal("protocol8 stopped migration failed", err)
	}
	request.Head = f8Head
	raw, _ = json.Marshal(request)
	if receipt, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 8); err != nil ||
		receipt.Schema != 4 || receipt.Head != f8Head || receipt.Decision.RequestID != requestID {
		t.Fatalf("F8 read denied: %+v %v", receipt, err)
	}
	if _, err := verifyFriendDecisionSnapshotProtocol(ctx, path, raw, 7); err == nil {
		t.Fatal("F7 worker accepted F8 projection")
	}
}
