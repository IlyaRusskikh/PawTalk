package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayV2BudgetStoppedWorkersExactPolicyAndRetry(t *testing.T) {
	ctx := t.Context()
	room := t.TempDir()
	store, err := openMembershipStore(filepath.Join(room, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	binding := relayHostBinding{Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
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
	v1 := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 12, MaxBytes: 1200,
		PayloadOverheadBytes: 10, MarkerBytes: 8}
	v2 := v1
	v2.StreamID, v2.MaxRecords, v2.MaxBytes = v2Stream, 4, 400
	if err := relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, v1); err != nil {
		t.Fatal(err)
	}
	authority := relayAuthorityDatabase{db: store.db, scope: scope, maxRows: 1024, protocol: 6}
	digest, err := authority.authorityDigestForProtocol(ctx, tx, 6)
	if err != nil {
		t.Fatal(err)
	}
	prior := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("d", 64), Digest: digest}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_server_authority
		(id,relay_id,generation_id,revision,operation,digest) VALUES(1,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, prior.Revision, prior.Operation, prior.Digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `PRAGMA user_version=`+strconv.Itoa(protectedStandaloneSchemaVersion)); err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: v1, NextV1: v1, V2: v2,
		MailboxBytes: 1600, QueueMaxReservations: 10, QueueMaxRetainedReservations: 16,
		QueueMaxReservedBytes: 600, FirstContactBytes: 200, TotalStoreBytes: 1800}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	budgetWire := func(b relaypolicy.DeviceMailboxBrokerBudget) relayV2BudgetWire {
		return relayV2BudgetWire{StreamID: b.StreamID, MaxRecords: strconv.FormatInt(b.MaxRecords, 10),
			MaxBytes: strconv.FormatInt(b.MaxBytes, 10), PayloadOverheadBytes: strconv.FormatInt(b.PayloadOverheadBytes, 10),
			MarkerBytes: strconv.FormatInt(b.MarkerBytes, 10)}
	}
	policy, err := json.Marshal(relayV2PolicyWire{PreviousV1: budgetWire(v1), NextV1: budgetWire(approved.NextV1),
		V2: budgetWire(v2), MailboxBytes: "1600", QueueMaxReservations: "10",
		QueueMaxRetainedReservations: "16", QueueMaxReservedBytes: "600", FirstContactBytes: "200",
		TotalStoreBytes: "1800", AuthorityEvidenceBytes: "0"})
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	key[0] = 9
	frame := relayPreacceptPlanFrame{Version: 1, Binding: binding, Head: prior,
		Operation: strings.Repeat("e", 64), Nonce: strings.Repeat("f", 64), Key: hex.EncodeToString(key[:]),
		Policy: policy, PolicyDigest: approved.DecisionDigest}
	sign := func(domain string) {
		fields := relayPreacceptPlanFields(frame)
		if frame.Successor != nil {
			fields = relayPreacceptCommitFields(frame)
		}
		proof, err := relayHostMAC(key, append([]string{domain}, fields...)...)
		if err != nil {
			t.Fatal(err)
		}
		frame.MAC = hex.EncodeToString(proof)
	}
	call := func(plan bool) ([]byte, error) {
		wire, err := json.Marshal(frame)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if plan {
			err = runRelayV2BudgetPlanWorker(ctx, room, bytes.NewReader(append(wire, '\n')), &output)
		} else {
			err = runRelayV2BudgetCommitWorker(ctx, room, bytes.NewReader(append(wire, '\n')), &output)
		}
		return output.Bytes(), err
	}
	sign(relayV2BudgetPlanRequestDomain)
	oldDigest := frame.PolicyDigest
	frame.PolicyDigest = strings.Repeat("0", 64)
	if output, err := call(true); err == nil || len(output) != 0 {
		t.Fatal("tampered digest planned")
	}
	frame.PolicyDigest = oldDigest
	// A signed numerical split alone cannot shrink the existing physical v1
	// stream. That would make the next strict broker reopen fail.
	shrink := approved
	shrink.NextV1.MaxRecords, shrink.NextV1.MaxBytes = 8, 800
	shrink.MailboxBytes, shrink.TotalStoreBytes = 1200, 1400
	if digest, err := relaypolicy.DeviceMailboxBudgetSplitDigest(scope, shrink); err == nil || digest != "" {
		t.Fatal("physical v1 shrink received a Host policy digest")
	}
	frame.Policy, err = json.Marshal(relayV2PolicyWire{PreviousV1: budgetWire(v1), NextV1: budgetWire(shrink.NextV1),
		V2: budgetWire(v2), MailboxBytes: "1200", QueueMaxReservations: "10",
		QueueMaxRetainedReservations: "16", QueueMaxReservedBytes: "600", FirstContactBytes: "200",
		TotalStoreBytes: "1400", AuthorityEvidenceBytes: "0"})
	if err != nil {
		t.Fatal(err)
	}
	frame.PolicyDigest = strings.Repeat("0", 64)
	sign(relayV2BudgetPlanRequestDomain)
	if output, err := call(true); err == nil || len(output) != 0 {
		t.Fatal("physical v1 shrink planned")
	}
	frame.Policy, frame.PolicyDigest = policy, oldDigest
	sign(relayV2BudgetPlanRequestDomain)
	plannedWire, err := call(true)
	if err != nil {
		t.Fatal(err)
	}
	var planned relayPreacceptPlanFrame
	if json.Unmarshal(plannedWire, &planned) != nil || planned.Successor == nil ||
		planned.PolicyDigest != approved.DecisionDigest || len(planned.Policy) != 0 {
		t.Fatalf("bad F7 plan: %s", plannedWire)
	}
	frame.Successor = planned.Successor
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: *planned.Successor, Nonce: frame.Nonce, Key: frame.Key}, 7, false)
	sign(relayV2BudgetCommitRequestDomain)
	first, err := call(false)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := call(false); err != nil || !bytes.Equal(first, second) {
		t.Fatalf("exact F7 retry: %v", err)
	}
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: *planned.Successor, Nonce: frame.Nonce, Key: frame.Key}, 7, true)
	testRelayMigrationVerifyHead(t, room, relayPreacceptPlanFrame{Version: 1, Binding: binding,
		Head: prior, Nonce: frame.Nonce, Key: frame.Key}, 6, false)
}

func TestRelayV2BudgetBrokerMACCrossPlatformVector(t *testing.T) {
	var key [32]byte
	key[0] = 9
	frame := relayV2BudgetBrokerFrame{relayPreacceptPlanFrame: relayPreacceptPlanFrame{
		Version: 1,
		Binding: relayHostBinding{Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		Head:      relayHostAuthorityHead{Revision: 6, Operation: strings.Repeat("d", 64), Digest: strings.Repeat("e", 64)},
		Operation: strings.Repeat("f", 64), Nonce: strings.Repeat("1", 64),
		Successor:    &relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("2", 64)},
		PolicyDigest: "4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38",
	}, MaxEnvelopeBytes: "1024"}
	mac, err := relayHostMAC(key, append([]string{relayV2BudgetBrokerRequestDomain}, relayV2BudgetBrokerFields(frame)...)...)
	if err != nil || hex.EncodeToString(mac) != "350178ac41fff414c5108a1e7dd0780c74152174efe5f83db7e61eff975944ca" {
		t.Fatalf("F7 broker request MAC = %x, %v", mac, err)
	}
	for i := range key {
		key[i] = 'K'
	}
	frame.Binding = relayHostBinding{Project: "pawtalk-111111111111", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("2", 32)}
	frame.Head = relayHostAuthorityHead{Revision: 6, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)}
	frame.Operation = strings.Repeat("e", 64)
	frame.Nonce = strings.Repeat("6", 64)
	frame.Successor = &relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("e", 64), Digest: strings.Repeat("f", 64)}
	frame.MaxEnvelopeBytes = "390"
	mac, err = relayHostMAC(key, append([]string{relayV2BudgetBrokerRequestDomain}, relayV2BudgetBrokerFields(frame)...)...)
	if err != nil || hex.EncodeToString(mac) != "de1aa2b5267f8e987a7bde67097fd8375ee553ac9bc7a71418dfcb62ed9699a8" {
		t.Fatalf("Manager F7 broker request MAC = %x, %v", mac, err)
	}
}
