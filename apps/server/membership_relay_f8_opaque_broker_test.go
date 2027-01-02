//go:build linux || windows

package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestF8OpaqueBudgetRequiresBothDirectionsAndTerminalHeadroom(t *testing.T) {
	limits := relaypolicy.OpaqueFriendLimits{MaxRetainedEvents: 592, MaxEnvelopeBytes: 8192, MaxReservedBytes: 9699328}
	budget := relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 1184, MaxBytes: 10911744,
		PayloadOverheadBytes: 512, MarkerBytes: 512}
	if !f8OpaqueBudgetFits(limits, budget) {
		t.Fatal("exact two-way budget rejected")
	}
	smaller := budget
	smaller.MaxRecords--
	if f8OpaqueBudgetFits(limits, smaller) {
		t.Fatal("missing reverse record admitted")
	}
	smaller = budget
	smaller.MaxBytes--
	if f8OpaqueBudgetFits(limits, smaller) {
		t.Fatal("missing terminal space admitted")
	}
	limits.MaxReservedBytes--
	if f8OpaqueBudgetFits(limits, budget) {
		t.Fatal("missing logical receipt reservation admitted")
	}
}

func TestF8OpaqueBrokerIsolatedRetryCleanupAndCheckpoint(t *testing.T) {
	ctx := t.Context()
	scope, legacy := testEmbeddedRelayBrokerConfig(t, "e")
	v2 := legacy
	var err error
	v2.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	broker, err := openEmbeddedRelayBrokerForOwnerV2(ctx, store, scope, legacy, v2, 4096, nil, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	limits := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 1, MaxRetainedEvents: 1,
		MaxEventsPerCapability: 1, MaxEnvelopeBytes: 4096, MaxReservedBytes: 8192, MaxLifetime: time.Hour}
	route := &f8OpaqueBroker{broker: broker, scope: scope, limits: limits}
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
	if _, err := tx.ExecContext(ctx, `CREATE TABLE relay_policy_schema(id INTEGER PRIMARY KEY, version INTEGER);
		INSERT INTO relay_policy_schema VALUES (1,6);
		CREATE TABLE relay_device_mailbox_broker_slots_v2(relay_id TEXT,generation_id TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.InstallFriendDecisionV7LeaseMarkerSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := requireEmptyF8OpaqueLedger(ctx, tx, scope); err != nil {
		t.Fatal(err)
	}
	eventID, receiptID := relayJetStreamTestKey("event"), relayJetStreamTestKey("receipt")
	eventKey, _ := relaypolicy.OpaqueFriendPrototypeBrokerKey(scope, eventID)
	receiptKey, _ := relaypolicy.OpaqueFriendReceiptBrokerKey(scope, receiptID)
	expires := time.Now().Add(time.Minute).Truncate(time.Millisecond)
	payload := []byte("opaque protected payload")
	digest := sha256.Sum256(payload)
	sender, recipient := relayJetStreamTestKey("sender"), relayJetStreamTestKey("recipient")
	first, second := relayJetStreamTestKey("first"), relayJetStreamTestKey("second")
	secret := sha256.Sum256([]byte("capability"))
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_friend_opaque_capabilities
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)`, scope.RelayID, scope.GenerationID, secret[:], "request",
		sender, first, "first-grant", recipient, second, "second-grant", expires.Add(-time.Hour).UnixMilli(), expires.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.RecordFriendDecisionV7LeaseMarker(ctx, tx, scope, secret, "{}", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := route.PutIfAbsent(ctx, "v2-"+eventKey, payload, expires); err == nil {
		t.Fatal("already-prefixed key accepted")
	}
	for _, key := range []string{eventKey, receiptKey} {
		if err := route.PutIfAbsent(ctx, key, payload, expires); err != nil {
			t.Fatal(err)
		}
		if err := route.PutIfAbsent(ctx, key, []byte("changed"), expires); err == nil {
			t.Fatal("duplicate key overwritten")
		}
		if legacyRow, err := broker.Lookup(ctx, key); err != nil || legacyRow != nil {
			t.Fatal("opaque record reached V1")
		}
	}
	event, err := route.Lookup(ctx, eventKey)
	if err != nil || event == nil || event.CiphertextDigest != digest {
		t.Fatal("event readback failed", err)
	}
	receipt, err := route.Lookup(ctx, receiptKey)
	if err != nil || receipt == nil || receipt.CiphertextDigest != digest {
		t.Fatal("receipt readback failed", err)
	}
	if got, err := route.Get(ctx, receiptKey, receipt.Sequence, receipt.CiphertextBytes); err != nil || got == nil ||
		string(got.Ciphertext) != string(payload) {
		t.Fatal("receipt delivery failed", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_friend_opaque_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)`,
		scope.RelayID, scope.GenerationID, eventID, secret[:], sender, first, recipient, second, digest[:],
		len(payload), expires.UnixMilli(), event.Sequence); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_friend_opaque_receipts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)`,
		scope.RelayID, scope.GenerationID, eventID, receiptID, recipient, second, sender, first, digest[:],
		len(payload), expires.UnixMilli(), receipt.Sequence); err != nil {
		t.Fatal(err)
	}
	lookup := func(ctx context.Context, address string) (*relaypolicy.BrokerFriendRequest, bool, error) {
		raw, err := broker.lookup(ctx, address)
		if err != nil || raw == nil {
			return nil, false, err
		}
		record, terminal, err := broker.metadata(raw)
		return &record, terminal, err
	}
	if count, err := route.verifyCheckpoint(ctx, tx, scope, lookup); err != nil || count != 2 {
		t.Fatal("checkpoint lost a direction", count, err)
	}
	if err := requireEmptyF8OpaqueLedger(ctx, tx, scope); err == nil {
		t.Fatal("restart reinterpreted occupied legacy or V2 rows")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, cleanup := range []func(context.Context, *sql.DB, relaypolicy.DeviceMailboxCleanupBroker, relaypolicy.FriendCodeScope, time.Time, string) (bool, error){
		relaypolicy.ReconcileOpaqueFriendReceipt, relaypolicy.ReconcileOpaqueFriendPrototypeEvent,
	} {
		if done, err := cleanup(ctx, db, route, scope, expires.Add(time.Second), eventID); err != nil || !done {
			t.Fatal("terminal retirement failed", err)
		}
	}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if count, err := route.verifyCheckpoint(ctx, tx, scope, lookup); err != nil || count != 2 {
		t.Fatal("terminal markers not counted", count, err)
	}
	if err := requireEmptyF8OpaqueLedger(ctx, tx, scope); err == nil {
		t.Fatal("release incorrectly reset the routing epoch")
	}
	broker.Close()
	reopened, err := openEmbeddedRelayBrokerForOwnerV2(ctx, store, scope, legacy, v2, 4096, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	broker = reopened
	if count, err := route.verifyCheckpoint(ctx, tx, scope, lookup); err != nil || count != 2 {
		t.Fatal("reopened streams lost terminal markers", count, err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM relay_friend_decision_v7_lease_markers"); err != nil {
		t.Fatal(err)
	}
	if _, err := route.verifyCheckpoint(ctx, tx, scope, lookup); err == nil {
		t.Fatal("unmarked event admitted into the F8 snapshot")
	}
}
