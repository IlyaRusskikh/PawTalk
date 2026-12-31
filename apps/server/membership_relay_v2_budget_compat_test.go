package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayV2BudgetSchemaFiveRejectsProtocolSixAuthority(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	for _, upgrade := range []func(context.Context, *sql.Tx) error{
		ensureRelayPreacceptGenesisSchema, ensureRelayDecisionHeadGenesisSchema,
		ensureRelaySuccessorPreKeyGenesisSchema,
	} {
		if err := upgrade(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2Stream, err := relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v1 := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 2, MaxBytes: 4096,
		PayloadOverheadBytes: 10, MarkerBytes: 20}
	v2 := v1
	v2.StreamID = v2Stream
	if err := relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, v1); err != nil {
		t.Fatal(err)
	}
	predecessor := relayAuthorityDatabase{db: db, scope: scope, maxRows: 1024, protocol: 6}
	priorDigest, err := predecessor.authorityDigestForProtocol(ctx, tx, 6)
	if err != nil {
		t.Fatalf("F6 predecessor unavailable: %v", err)
	}
	prior := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("c", 64), Digest: priorDigest}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_server_authority
		(id,relay_id,generation_id,revision,operation,digest) VALUES(1,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, prior.Revision, prior.Operation, prior.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: v1, NextV1: v1, V2: v2,
		MailboxBytes: v1.MaxBytes + v2.MaxBytes, QueueMaxReservations: 4,
		QueueMaxRetainedReservations: 4, QueueMaxReservedBytes: 4096,
		FirstContactBytes: 512, TotalStoreBytes: v1.MaxBytes + v2.MaxBytes + 512,
		AuthorityEvidenceBytes: 65536}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	read, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	planned, err := predecessor.planRelayV2BudgetMigration(ctx, read, prior, strings.Repeat("d", 64), approved)
	_ = read.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	changed := approved
	changed.QueueMaxReservedBytes++
	if err := predecessor.commitPreparedRelayV2BudgetMigration(ctx, prior, planned, changed); err == nil {
		t.Fatal("changed capacity committed against prepared F7 head")
	}
	if err := predecessor.commitPreparedRelayV2BudgetMigration(ctx, prior, planned, approved); err != nil {
		t.Fatal(err)
	}
	if err := predecessor.commitPreparedRelayV2BudgetMigration(ctx, prior, planned, approved); err != nil {
		t.Fatalf("exact commit retry: %v", err)
	}
	verify, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer verify.Rollback()
	if _, err := predecessor.authorityDigestForProtocol(ctx, verify, 6); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("F6 authority accepted schema5: %v", err)
	}
	if digest, err := predecessor.authorityDigestForProtocol(ctx, verify, 7); err != nil || digest != planned.Digest {
		t.Fatalf("F7 projection cannot verify split: %v", err)
	}
	var kind string
	var strict bool
	if err := verify.QueryRowContext(ctx, `SELECT type,strict FROM pragma_table_list
		WHERE schema='main' AND name=?`, relayFriendDecisionEventFenceTable).Scan(&kind, &strict); err != nil || kind != "table" || !strict {
		t.Fatalf("F7 opaque event fence schema absent: %s %v %v", kind, strict, err)
	}
	_ = verify.Rollback()
	changedTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = changedTx.ExecContext(ctx, `INSERT INTO relay_friend_decision_event_fences
		(relay_id,generation_id,requester_id,request_id,event_digest,requester_device_id,
		recipient_id,request_digest,decision_head_digest,decision_origin_protocol,
		predecessor_head_digest,decision_epoch,audience_digest,scope_digest,audience_count,phase,receipts_root)
		VALUES(?,?,?,?,?,?,?,?,?,6,?,1,?,?,1,'PENDING',?)`, scope.RelayID, scope.GenerationID,
		strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64),
		strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64),
		strings.Repeat("7", 64), strings.Repeat("8", 64), strings.Repeat("9", 64), strings.Repeat("a", 64),
		relaypolicy.EmptyFriendDecisionEventReceiptsRoot)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := predecessor.authorityDigestForProtocol(ctx, changedTx, 7); err != nil || digest == planned.Digest {
		t.Fatalf("opaque pending fence omitted from F7 authority: %s %v", digest, err)
	}
	_ = changedTx.Rollback()
}
