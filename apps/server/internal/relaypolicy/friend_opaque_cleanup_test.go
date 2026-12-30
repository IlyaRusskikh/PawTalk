package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"
)

var errOpaqueCleanupFixture = errors.New("opaque broker outcome unknown")
var errOpaqueObservationLost = errors.New("Host observation invalidated")

// A marker keeps the exact key occupied after the ciphertext is removed.
// Lookup intentionally hides it, just like the embedded broker's public API.
type opaqueCleanupBroker struct {
	items, markers map[string]BrokerFriendRequest
	next           uint64
	failDelete     bool
	failKey        string
	failConfirm    bool
}

func (broker *opaqueCleanupBroker) Lookup(_ context.Context, key string) (*BrokerFriendRequest, error) {
	if row, ok := broker.items[key]; ok {
		return &row, nil
	}
	return nil, nil
}

func (broker *opaqueCleanupBroker) PutIfAbsent(_ context.Context, key string, data []byte, expiry time.Time) error {
	if _, exists := broker.items[key]; exists {
		return ErrOpaqueFriendConflict
	}
	if _, exists := broker.markers[key]; exists {
		return ErrOpaqueFriendConflict
	}
	if broker.items == nil {
		broker.items = make(map[string]BrokerFriendRequest)
	}
	broker.next++
	broker.items[key] = BrokerFriendRequest{Sequence: broker.next + 40, CiphertextBytes: int64(len(data)),
		CiphertextDigest: sha256.Sum256(data), ExpiresAt: expiry}
	return nil
}

func (broker *opaqueCleanupBroker) Delete(_ context.Context, key string, sequence uint64) error {
	row, exists := broker.items[key]
	if !exists || row.Sequence != sequence {
		return ErrOpaqueFriendConflict
	}
	if broker.failDelete || broker.failKey == key {
		return errOpaqueCleanupFixture
	}
	delete(broker.items, key)
	if broker.markers == nil {
		broker.markers = make(map[string]BrokerFriendRequest)
	}
	broker.markers[key] = row
	return nil
}

func (broker *opaqueCleanupBroker) ConfirmAbsent(_ context.Context, key string, expected BrokerFriendRequest) error {
	if broker.failConfirm {
		return errOpaqueCleanupFixture
	}
	if _, exists := broker.items[key]; exists {
		return errOpaqueCleanupFixture
	}
	if broker.markers == nil {
		broker.markers = make(map[string]BrokerFriendRequest)
	}
	if marker, exists := broker.markers[key]; exists {
		if expected.Sequence != 0 && marker.Sequence != expected.Sequence ||
			marker.CiphertextBytes != expected.CiphertextBytes ||
			marker.CiphertextDigest != expected.CiphertextDigest ||
			!marker.ExpiresAt.Equal(expected.ExpiresAt) {
			return ErrOpaqueFriendConflict
		}
		return nil
	}
	broker.markers[key] = expected
	return nil
}

func (broker *opaqueCleanupBroker) checkpoint(_ context.Context, key string) (*BrokerFriendRequest, bool, error) {
	if marker, exists := broker.markers[key]; exists {
		return &marker, true, nil
	}
	if row, exists := broker.items[key]; exists {
		return &row, false, nil
	}
	return nil, false, nil
}

func opaqueCleanupCheckpoint(t *testing.T, db *sql.DB, broker *opaqueCleanupBroker,
	scope FriendCodeScope, limits OpaqueFriendLimits) (uint64, error) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	return VerifyOpaqueFriendBrokerCheckpoint(t.Context(), tx, scope, limits, broker.checkpoint)
}

func TestOpaqueFriendCleanupReleasesOnlyAfterBrokerFenceAndRetainsIDs(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	limits.MaxReservedBytes = 128
	if _, err := db.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	broker := &opaqueCleanupBroker{}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
		opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil {
		t.Fatal(err)
	}
	if done, err := ReconcileOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now, event.EventID); err != nil || done {
		t.Fatalf("transport publication alone released quota: %v %v", done, err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE main.relay_friend_opaque_events SET acknowledged=1
		WHERE relay_id=? AND generation_id=? AND event_id=?`, scope.RelayID, scope.GenerationID, event.EventID); err != nil {
		t.Fatal(err)
	}
	if done, err := ReconcileOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now, event.EventID); err != nil || done {
		t.Fatalf("forward ACK without application receipt released quota: %v %v", done, err)
	}
	receipt := OpaqueFriendReceiptEnvelope{EventID: event.EventID, ReceiptID: "receipt-cleanup-1",
		SenderID: event.RecipientID, SenderDeviceID: event.RecipientDeviceID,
		SenderGrantID: "recipient-grant", RecipientID: event.SenderID,
		RecipientDeviceID: event.SenderDeviceID, ExpiresAt: event.ExpiresAt,
		Ciphertext: []byte("opaque signed application outcome")}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		_, _, err := ReserveOpaqueFriendReceipt(t.Context(), tx, scope, now, limits, receipt)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOpaqueFriendReceipt(t.Context(), db, broker, scope,
		opaqueFixedClock(now), event.EventID, receipt.SenderGrantID, receipt.Ciphertext); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE main.relay_friend_opaque_receipts SET acknowledged=1
		WHERE relay_id=? AND generation_id=? AND event_id=?`, scope.RelayID, scope.GenerationID, event.EventID); err != nil {
		t.Fatal(err)
	}
	broker.failConfirm = true
	if done, err := ReconcileOpaqueFriendReceipt(t.Context(), db, broker, scope, now, event.EventID); done || !errors.Is(err, errOpaqueCleanupFixture) {
		t.Fatalf("uncertain broker fence released receipt: %v %v", done, err)
	}
	var released int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM main.relay_friend_opaque_receipt_released`).Scan(&released); err != nil || released != 0 {
		t.Fatalf("uncertain deletion was charged: %d %v", released, err)
	}
	broker.failConfirm = false
	if done, err := reconcileOpaqueFriendReceipt(t.Context(), db, broker, scope, now, event.EventID,
		func(context.Context, *sql.Tx) error { return errOpaqueObservationLost }); done || !errors.Is(err, errOpaqueObservationLost) {
		t.Fatalf("Host loss after receipt terminal released quota: %v %v", done, err)
	}
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM main.relay_friend_opaque_receipt_released`).Scan(&released); err != nil || released != 0 {
		t.Fatalf("Host loss committed receipt release: %d %v", released, err)
	}
	if done, err := ReconcileOpaqueFriendReceipt(t.Context(), db, broker, scope, now, event.EventID); err != nil || !done {
		t.Fatalf("receipt cleanup after terminal proof: %v %v", done, err)
	}
	if done, err := ReconcileOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now, event.EventID); err != nil || !done {
		t.Fatalf("forward cleanup after exact reverse receipt: %v %v", done, err)
	}
	if count, err := opaqueCleanupCheckpoint(t, db, broker, scope, limits); err != nil || count != 2 {
		t.Fatalf("terminal records not reconciled: %d %v", count, err)
	}
	chargeTx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	charged, chargeErr := ChargedRelayQueuedBytes(t.Context(), chargeTx, scope)
	chargeTx.Rollback()
	if chargeErr != nil || charged != 0 {
		t.Fatalf("Host queue and released journal disagree: %d %v", charged, chargeErr)
	}
	if done, err := ReconcileOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, now, event.EventID); err != nil || done {
		t.Fatalf("duplicate cleanup changed charge: %v %v", done, err)
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("released old event ID reaccepted: %v", err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		_, _, err := ReserveOpaqueFriendReceipt(t.Context(), tx, scope, now, limits, receipt)
		return err
	}); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("released old receipt was reaccepted: %v", err)
	}
	second := event
	second.EventID = "opaque-event-2"
	second.Ciphertext = bytes.Repeat([]byte{'x'}, 100)
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, second); err != nil {
		t.Fatalf("confirmed release did not free logical capacity: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), `DELETE FROM main.relay_friend_opaque_event_released`); err != nil {
		t.Fatal(err)
	}
	if _, err := opaqueCleanupCheckpoint(t, db, broker, scope, limits); !errors.Is(err, ErrOpaqueFriendJournal) {
		t.Fatalf("rollback of release marker was accepted: %v", err)
	}
}

func TestOpaqueFriendCleanupRecoversLostSQLiteCommitAndAmbiguousPublish(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	broker := &opaqueCleanupBroker{}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
		t.Fatal(err)
	}
	key, err := OpaqueFriendPrototypeBrokerKey(scope, event.EventID)
	if err != nil || broker.PutIfAbsent(t.Context(), key, event.Ciphertext, event.ExpiresAt) != nil {
		t.Fatal(err)
	}
	// The broker accepted bytes, but the SQLite sequence write was lost.
	// Expiry permits cleanup, never a replay of this occupied ID.
	expired := event.ExpiresAt.Add(time.Second)
	broker.failDelete = true
	if done, err := ReconcileOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, expired, event.EventID); done || err == nil {
		t.Fatalf("delete timeout released ambiguous payload: %v %v", done, err)
	}
	broker.failDelete = false
	if _, err := db.ExecContext(t.Context(), `CREATE TRIGGER main.opaque_cleanup_fail BEFORE INSERT ON relay_friend_opaque_event_released
		BEGIN SELECT RAISE(FAIL, 'injected writer failure'); END`); err != nil {
		t.Fatal(err)
	}
	if done, err := ReconcileOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, expired, event.EventID); done || err == nil {
		t.Fatalf("SQLite failure released charge: %v %v", done, err)
	}
	if _, err := db.ExecContext(t.Context(), `DROP TRIGGER main.opaque_cleanup_fail`); err != nil {
		t.Fatal(err)
	}
	if done, err := ReconcileOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, expired, event.EventID); err != nil || !done {
		t.Fatalf("marker and retained reservation did not recover: %v %v", done, err)
	}
	if _, exists := broker.markers[key]; !exists {
		t.Fatal("terminal broker marker missing after recovered cleanup")
	}
	if count, err := opaqueCleanupCheckpoint(t, db, broker, scope, limits); err != nil || count != 1 {
		t.Fatalf("ambiguous publication terminal not verifiable: %d %v", count, err)
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("old ambiguous event ID was reaccepted: %v", err)
	}
}

func TestOpaqueFriendCleanupSweepAdvancesPastAmbiguousDeletion(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	broker := &opaqueCleanupBroker{}
	second := event
	second.EventID = "opaque-event-2"
	second.Ciphertext = []byte("second immutable event")
	for _, item := range []OpaqueFriendEnvelope{event, second} {
		if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, item); err != nil {
			t.Fatal(err)
		}
		if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
			opaqueFixedClock(now), item.EventID, item.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	key, err := OpaqueFriendPrototypeBrokerKey(scope, event.EventID)
	if err != nil {
		t.Fatal(err)
	}
	broker.failKey = key
	var sweep OpaqueFriendCleanupSweep
	expired := event.ExpiresAt.Add(time.Second)
	if count, err := sweep.Reconcile(t.Context(), db, broker, scope, expired, 1); count != 0 || !errors.Is(err, errOpaqueCleanupFixture) {
		t.Fatalf("ambiguous first deletion: %d %v", count, err)
	}
	if count, err := sweep.Reconcile(t.Context(), db, broker, scope, expired, 1); count != 1 || err != nil {
		t.Fatalf("later event starved behind ambiguous deletion: %d %v", count, err)
	}
	if count, err := sweep.Reconcile(t.Context(), db, broker, scope, expired, 1); count != 0 || err != nil {
		t.Fatalf("cursor did not complete a bounded pass: %d %v", count, err)
	}
	broker.failKey = ""
	if count, err := sweep.Reconcile(t.Context(), db, broker, scope, expired, 1); count != 1 || err != nil {
		t.Fatalf("ambiguous event did not recover on later pass: %d %v", count, err)
	}
}

func TestOpaqueFriendCleanupRejectsHostLossAfterBrokerTerminal(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	broker := &opaqueCleanupBroker{}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
		opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil {
		t.Fatal(err)
	}
	expired := event.ExpiresAt.Add(time.Second)
	var sweep OpaqueFriendCleanupSweep
	key, err := OpaqueFriendPrototypeBrokerKey(scope, event.EventID)
	if err != nil {
		t.Fatal(err)
	}
	check := func(_ context.Context, _ *sql.Tx) error {
		if _, ok := broker.markers[key]; !ok {
			t.Fatal("Host check ran before broker terminal proof")
		}
		return errOpaqueObservationLost
	}
	if count, err := sweep.ReconcileChecked(t.Context(), db, broker, scope, expired, 1, check); count != 0 || !errors.Is(err, errOpaqueObservationLost) {
		t.Fatalf("Host loss after broker terminal released charge: %d %v", count, err)
	}
	var released int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM main.relay_friend_opaque_event_released`).Scan(&released); err != nil || released != 0 {
		t.Fatalf("Host loss committed release tombstone: %d %v", released, err)
	}
	if count, err := opaqueCleanupCheckpoint(t, db, broker, scope, limits); !errors.Is(err, ErrOpaqueFriendJournal) || count != 0 {
		t.Fatalf("broker terminal with rollback went unnoticed: %d %v", count, err)
	}
	// A subsequent verified observation can finish the same terminal marker.
	if count, err := sweep.ReconcileChecked(t.Context(), db, broker, scope, expired, 1, nil); count != 0 || err != nil {
		t.Fatalf("failed cursor did not finish pass: %d %v", count, err)
	}
	if count, err := sweep.ReconcileChecked(t.Context(), db, broker, scope, expired, 1, nil); count != 1 || err != nil {
		t.Fatalf("verified retry did not finish release: %d %v", count, err)
	}
}
