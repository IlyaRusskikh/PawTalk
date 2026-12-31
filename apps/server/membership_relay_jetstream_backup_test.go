//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

func TestEmbeddedRelayBrokerV2CheckpointCoversBothStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture, mailbox, _, request, staging := testRelayAggregateCheckpoint(t)
	scope := fixture.scope
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	var err error
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	budget.MaxRecords = 8
	total := 2 * budget.MaxBytes // Test-only explicit two-stream physical allocation.
	store := t.TempDir()
	broker, err := startEmbeddedRelayBroker(ctx, store, total)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	broker.streamID, broker.maxBytes = budget.StreamID, mailbox.limits.MaxEnvelopeBytes
	broker.streamV2ID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2Budget := budget
	v2Budget.StreamID = broker.streamV2ID
	legacy := jetstream.StreamConfig{
		Name: budget.StreamID, Subjects: []string{relayBrokerSubject + "*"}, Storage: jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy, Discard: jetstream.DiscardNew,
		MaxMsgs: budget.MaxRecords, MaxBytes: budget.MaxBytes, MaxMsgsPerSubject: 1,
		MaxMsgSize: int32(mailbox.limits.MaxEnvelopeBytes + relayBrokerMinPayloadCharge), Replicas: 1, MaxConsumers: 1,
		DenyDelete: true, DenyPurge: true, PersistMode: jetstream.DefaultPersistMode,
	}
	if err := broker.openStream(ctx, legacy, true); err != nil {
		t.Fatal(err)
	}
	if err := broker.openV2Stream(ctx, v2Budget, mailbox.limits.MaxEnvelopeBytes, jetstream.FileStorage, true); err != nil {
		t.Fatal(err)
	}
	broker.backupStore, broker.backupBudget = store, budget
	broker.backupDeviceMaxBytes, broker.backupMaxStoreBytes = mailbox.limits.MaxEnvelopeBytes, total
	mailbox.broker, mailbox.limits.DeviceBrokerBudget, mailbox.limits.DeviceBrokerV2Budget = broker, &budget, &v2Budget
	provisionTestEmbeddedRelayBudget(t, ctx, fixture, &request, budget)
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: budget, NextV1: budget,
		V2: v2Budget, MailboxBytes: total, QueueMaxReservations: 32,
		QueueMaxRetainedReservations: 32, QueueMaxReservedBytes: 128 << 10,
		FirstContactBytes: 4096, TotalStoreBytes: total + 4096}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	mailbox.limits.DeviceBrokerV2DecisionDigest = approved.DecisionDigest
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.MigrateDeviceMailboxBrokerBudgetSplit(ctx, tx, scope, approved)
	}
	head, err := fixture.gate.authority.plan(ctx, request.Head, strings.Repeat("e", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.gate.authority.commitPrepared(ctx, request.Head, head, mutation); err != nil {
		t.Fatal(err)
	}
	request.Head = head
	submit := func(id string) {
		t.Helper()
		if _, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, relayDeviceSubmission{
			RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
			EnvelopeID: id, ExpiresAt: fixture.now.Add(time.Minute), Ciphertext: []byte("opaque " + id[:8]),
		}); err != nil {
			t.Fatal(err)
		}
	}
	submit(strings.Repeat("b", 64))
	submit(relaypolicy.DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", fixture.now.UnixMilli()) + strings.Repeat("c", 40))
	proof, err := mailbox.produceAggregateRelayCheckpoint(ctx, staging, request, 128<<10)
	if err != nil {
		t.Fatalf("two-stream checkpoint failed: %v", err)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, request, proof, fixture.gate.secret, 128<<10); err != nil {
		t.Fatal(err)
	}
	if err := broker.PutIfAbsent(ctx, "v2-"+relayJetStreamTestKey("unledgered v2 payload"),
		[]byte("unledgered ciphertext"), fixture.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	orphan := request
	orphan.OperationID = strings.Repeat("f", 32)
	if _, err := mailbox.produceAggregateRelayCheckpoint(ctx, staging, orphan, 128<<10); !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("two-stream checkpoint accepted a v2 record absent from SQLite: %v", err)
	}
}

func provisionTestEmbeddedRelayBudget(t *testing.T, ctx context.Context, fixture *managedAttachmentTestFixture,
	request *relaySQLiteCheckpointRequest, budget relaypolicy.DeviceMailboxBrokerBudget) {
	t.Helper()
	authority := fixture.gate.authority
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, fixture.scope, budget)
	}
	head, err := authority.plan(ctx, request.Head, strings.Repeat("d", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, request.Head, head, mutation); err != nil {
		t.Fatal(err)
	}
	request.Head = head
}

func TestEmbeddedRelayBrokerAggregateCheckpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture, mailbox, _, request, staging := testRelayAggregateCheckpoint(t)
	scope := fixture.scope
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	var err error
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	budget.MaxRecords = 8
	store := t.TempDir()
	broker, err := openEmbeddedRelayBroker(ctx, store, scope, budget, mailbox.limits.MaxEnvelopeBytes, true)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	mailbox.broker, mailbox.limits.DeviceBrokerBudget = broker, &budget
	provisionTestEmbeddedRelayBudget(t, ctx, fixture, &request, budget)
	submit := func(id string, ttl time.Duration) {
		t.Helper()
		_, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, relayDeviceSubmission{
			RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
			EnvelopeID: strings.Repeat(id, 64), ExpiresAt: fixture.now.Add(ttl), Ciphertext: []byte("opaque " + id),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	submit("b", time.Second)
	submit("c", 30*time.Second)
	fixture.now = fixture.now.Add(2 * time.Second)
	if count, err := mailbox.reconcile(ctx, &relaypolicy.DeviceMailboxCleanupSweep{}, 4); err != nil || count != 1 {
		t.Fatalf("expired payload did not leave one terminal slot: %d, %v", count, err)
	}
	proof, err := mailbox.produceAggregateRelayCheckpoint(ctx, staging, request, 64<<10)
	if err != nil {
		t.Fatalf("could not verify the actual pending ciphertext and expired terminal slot: %v", err)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, request, proof, fixture.gate.secret, 64<<10); err != nil {
		t.Fatal(err)
	}
	if err := broker.PutIfAbsent(ctx, relayJetStreamTestKey("outside this ledger"), []byte("opaque unrelated record"),
		fixture.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	bad := request
	bad.OperationID = strings.Repeat("f", 32)
	if _, err := mailbox.produceAggregateRelayCheckpoint(ctx, staging, bad, 64<<10); !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("checkpoint accepted data outside the SQLite ledger: %v", err)
	}
	if _, err := staging.Stat("checkpoint-" + bad.OperationID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid checkpoint kept staged bytes: %v", err)
	}
	if _, err := broker.Lookup(ctx, relayJetStreamTestKey("outside this ledger")); err != nil {
		t.Fatalf("failed nonterminal checkpoint did not release broker: %v", err)
	}
}

func TestEmbeddedRelayBrokerCombinedFirstContactAndDeviceCheckpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture, mailbox, _, request, staging := testRelayAggregateCheckpoint(t)
	scope := fixture.scope
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	var err error
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	budget.MaxRecords = 1
	firstContact := relaypolicy.FirstContactBrokerBudget{
		MaxEnvelopeBytes: 32, MaxReservedBytes: 32, MaxReservations: 1, Resolutions: true,
	}
	directory := t.TempDir()
	broker, err := openEmbeddedRelayBrokerForOwner(ctx, directory, scope, budget, mailbox.limits.MaxEnvelopeBytes, &firstContact, true)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	mailbox.broker, mailbox.limits.DeviceBrokerBudget = broker, &budget
	authority := fixture.gate.authority
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, budget); err != nil {
			return err
		}
		if err := relaypolicy.ProvisionFirstContactBrokerBudget(ctx, tx, scope, firstContact); err != nil {
			return err
		}
		return seedRelayAuthorityFriendRequest(ctx, tx, fixture.relaySessionTestFixture)
	}
	head, err := authority.plan(ctx, request.Head, strings.Repeat("d", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, request.Head, head, mutation); err != nil {
		t.Fatal(err)
	}
	request.Head = head
	first := relaypolicy.FriendRequestEnvelope{RequesterID: strings.Repeat("e", 64), RecipientID: fixture.claim.ProfileID,
		RequestID: "request", QueueExpiresAt: fixture.now.Add(15 * time.Minute), Ciphertext: []byte("synthetic ciphertext")}
	seq, err := relaypolicy.PublishReservedFriendRequest(ctx, fixture.store.db, broker, scope, fixture.gate.clock, first)
	if err != nil || seq == 0 {
		t.Fatalf("publish reserved first-contact packet: %d, %v", seq, err)
	}
	device := relayDeviceSubmission{
		RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
		EnvelopeID: strings.Repeat("b", 64), ExpiresAt: fixture.now.Add(time.Minute),
		Ciphertext: []byte("opaque device packet"),
	}
	if _, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, device); err != nil {
		t.Fatalf("first-contact queue filled but used device headroom: %v", err)
	}
	device.EnvelopeID = strings.Repeat("c", 64)
	if _, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, device); !errors.Is(err, relaypolicy.ErrDeviceMailboxFull) {
		t.Fatalf("device mailbox borrowed first-contact capacity: %v", err)
	}
	proof, err := mailbox.produceAggregateRelayCheckpoint(ctx, staging, request, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, request, proof, fixture.gate.secret, 64<<10); err != nil {
		t.Fatal(err)
	}
	broker.Close()
	changed := firstContact
	changed.Resolutions = false
	if invalid, err := openEmbeddedRelayBrokerForOwner(ctx, directory, scope, budget, mailbox.limits.MaxEnvelopeBytes, &changed, false); err == nil {
		invalid.Close()
		t.Fatal("reopened a generation stream under changed first-contact capacity")
	}
	reopened, err := openEmbeddedRelayBrokerForOwner(ctx, directory, scope, budget, mailbox.limits.MaxEnvelopeBytes, &firstContact, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got, err := relaypolicy.PublishReservedFriendRequest(ctx, fixture.store.db, reopened, scope, fixture.gate.clock, first); err != nil || got != seq {
		t.Fatalf("exact first-contact retry changed its acceptance sequence after reopen: %d, %v", got, err)
	}
}

func TestEmbeddedRelayBrokerFinalCheckpointRetirement(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fixture, mailbox, _, request, staging := testRelayAggregateCheckpoint(t)
	scope := fixture.scope
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	var err error
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), scope, budget, mailbox.limits.MaxEnvelopeBytes, true)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	mailbox.broker, mailbox.limits.DeviceBrokerBudget = broker, &budget
	provisionTestEmbeddedRelayBudget(t, ctx, fixture, &request, budget)
	confirmed := false
	_, err = mailbox.captureAggregateRelayCheckpoint(ctx, staging, request, 64<<10,
		func(_ context.Context, proof relayAggregateCheckpoint, current func() error) error {
			if proof.BrokerSize == 0 || current() != nil {
				return errRelayAggregateCheckpointInvalid
			}
			if broker.mu.TryLock() {
				broker.mu.Unlock()
				return errRelayAggregateCheckpointInvalid
			}
			confirmed = true
			return errRelayCheckpointTerminalRequested
		})
	if !confirmed || err != errRelayCheckpointTerminalRetired {
		t.Fatalf("terminal snapshot did not retire the exact empty broker: confirmed=%v, err=%v", confirmed, err)
	}
	if _, err := broker.Lookup(ctx, relayJetStreamTestKey("after terminal stop")); !errors.Is(err, errEmbeddedRelayBroker) {
		t.Fatalf("retired broker accepted lookup: %v", err)
	}
}
