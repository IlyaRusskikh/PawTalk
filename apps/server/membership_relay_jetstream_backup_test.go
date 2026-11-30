//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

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
