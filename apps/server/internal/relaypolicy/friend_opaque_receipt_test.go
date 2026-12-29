package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
)

func TestOpaqueFriendReceiptSeparateExactReverseLedgerAndCheckpoint(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	eventBroker := &publicationTestBroker{}
	receiptBroker := &publicationTestBroker{}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, eventBroker, scope,
		opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil {
		t.Fatal(err)
	}
	receipt := OpaqueFriendReceiptEnvelope{EventID: event.EventID, ReceiptID: "receipt-1",
		SenderID: event.RecipientID, SenderDeviceID: event.RecipientDeviceID,
		SenderGrantID: "recipient-grant", RecipientID: event.SenderID,
		RecipientDeviceID: event.SenderDeviceID, ExpiresAt: event.ExpiresAt,
		Ciphertext: []byte("opaque Signal application receipt")}
	reserve := func(e OpaqueFriendReceiptEnvelope) (OpaqueFriendReceiptRecord, bool, error) {
		var row OpaqueFriendReceiptRecord
		var duplicate bool
		err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			var err error
			row, duplicate, err = ReserveOpaqueFriendReceipt(t.Context(), tx, scope, now, limits, e)
			return err
		})
		return row, duplicate, err
	}
	if row, duplicate, err := reserve(receipt); err != nil || duplicate || row.EventID != event.EventID {
		t.Fatalf("reserve reverse receipt: %+v duplicate=%v err=%v", row, duplicate, err)
	}
	if _, duplicate, err := reserve(receipt); err != nil || !duplicate {
		t.Fatalf("exact retry: duplicate=%v err=%v", duplicate, err)
	}
	changed := receipt
	changed.Ciphertext = []byte("changed receipt")
	if _, _, err := reserve(changed); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("changed retry accepted: %v", err)
	}
	changed = receipt
	changed.ReceiptID = "receipt-2"
	if _, _, err := reserve(changed); !errors.Is(err, ErrOpaqueFriendConflict) {
		t.Fatalf("second receipt for event accepted: %v", err)
	}
	changed = receipt
	changed.RecipientDeviceID = opaqueDevice('c')
	if _, _, err := reserve(changed); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("wrong reverse target accepted: %v", err)
	}
	key, err := OpaqueFriendReceiptBrokerKey(scope, receipt.ReceiptID)
	if err != nil {
		t.Fatal(err)
	}
	forwardKey, err := OpaqueFriendPrototypeBrokerKey(scope, event.EventID)
	if err != nil || key == forwardKey {
		t.Fatalf("broker namespace alias: %v", err)
	}
	verify := func() (uint64, error) {
		t.Helper()
		tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return VerifyOpaqueFriendBrokerCheckpoint(t.Context(), tx, scope, limits,
			func(ctx context.Context, lookupKey string) (*BrokerFriendRequest, bool, error) {
				if lookupKey == forwardKey {
					row, err := eventBroker.Lookup(ctx, lookupKey)
					return row, false, err
				}
				if lookupKey == key {
					row, err := receiptBroker.Lookup(ctx, lookupKey)
					return row, false, err
				}
				return nil, false, nil
			})
	}
	if count, err := verify(); err != nil || count != 1 {
		t.Fatalf("reserved receipt is not a delivered result: count=%d err=%v", count, err)
	}
	if sequence, err := PublishOpaqueFriendReceipt(t.Context(), db, receiptBroker, scope,
		opaqueFixedClock(now), event.EventID, receipt.SenderGrantID, receipt.Ciphertext); err != nil || sequence != 41 {
		t.Fatalf("publish reverse receipt: sequence=%d err=%v", sequence, err)
	}
	if count, err := verify(); err != nil || count != 2 {
		t.Fatalf("both payloads checked: count=%d err=%v", count, err)
	}
	if sequence, err := PublishOpaqueFriendReceipt(t.Context(), db, receiptBroker, scope,
		opaqueFixedClock(now), event.EventID, receipt.SenderGrantID, receipt.Ciphertext); err != nil || sequence != 41 || receiptBroker.puts != 1 {
		t.Fatalf("published retry: sequence=%d puts=%d err=%v", sequence, receiptBroker.puts, err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		items, _, err := ListOpaqueFriendReceiptsForDevice(t.Context(), tx, scope, now,
			event.SenderID, event.SenderDeviceID, "sender-grant", OpaqueFriendReceiptCursor{})
		if err != nil || len(items) != 1 || items[0].ReceiptID != receipt.ReceiptID {
			t.Fatalf("reverse inbox: %+v err=%v", items, err)
		}
		if err := AcknowledgeOpaqueFriendReceiptTransport(t.Context(), tx, scope, now,
			event.SenderID, event.SenderDeviceID, "sender-grant", event.EventID,
			sha256.Sum256([]byte("wrong bytes"))); !errors.Is(err, ErrOpaqueFriendDenied) {
			t.Fatalf("wrong transport digest accepted: %v", err)
		}
		return AcknowledgeOpaqueFriendReceiptTransport(t.Context(), tx, scope, now,
			event.SenderID, event.SenderDeviceID, "sender-grant", event.EventID,
			sha256.Sum256(receipt.Ciphertext))
	}); err != nil {
		t.Fatal(err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		items, _, err := ListOpaqueFriendReceiptsForDevice(t.Context(), tx, scope, now,
			event.SenderID, event.SenderDeviceID, "sender-grant", OpaqueFriendReceiptCursor{})
		if err != nil || len(items) != 0 {
			t.Fatalf("transport ACK did not clear reverse inbox: %+v err=%v", items, err)
		}
		return AcknowledgeOpaqueFriendReceiptTransport(t.Context(), tx, scope, now,
			event.SenderID, event.SenderDeviceID, "sender-grant", event.EventID,
			sha256.Sum256(receipt.Ciphertext))
	}); err != nil {
		t.Fatalf("ACK retry: %v", err)
	}
	if count, err := verify(); err != nil || count != 2 {
		t.Fatalf("transport ACK released receipt storage: count=%d err=%v", count, err)
	}
	receiptBroker.stored.CiphertextDigest = sha256.Sum256([]byte("wrong bytes"))
	if _, err := verify(); !errors.Is(err, ErrOpaqueFriendJournal) {
		t.Fatalf("receipt broker divergence accepted: %v", err)
	}
}

func TestOpaqueFriendReceiptRequiresPublishedOriginalAndCurrentGrant(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
		t.Fatal(err)
	}
	receipt := OpaqueFriendReceiptEnvelope{EventID: event.EventID, ReceiptID: "receipt-1",
		SenderID: event.RecipientID, SenderDeviceID: event.RecipientDeviceID,
		SenderGrantID: "recipient-grant", RecipientID: event.SenderID,
		RecipientDeviceID: event.SenderDeviceID, ExpiresAt: event.ExpiresAt,
		Ciphertext: []byte("opaque receipt")}
	try := func() error {
		return grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			_, _, err := ReserveOpaqueFriendReceipt(t.Context(), tx, scope, now, limits, receipt)
			return err
		})
	}
	if err := try(); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("unpublished event received reply: %v", err)
	}
	broker := &publicationTestBroker{}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
		opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil {
		t.Fatal(err)
	}
	receipt.SenderGrantID = "sender-grant"
	if err := try(); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("wrong recipient grant accepted: %v", err)
	}
	receipt.SenderGrantID = "recipient-grant"
	if err := try(); err != nil {
		t.Fatalf("valid reserve: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE main.relay_friend_opaque_capabilities
		SET revoked_at_ms=? WHERE relay_id=? AND generation_id=?`,
		now.UnixMilli(), scope.RelayID, scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOpaqueFriendReceipt(t.Context(), db, &publicationTestBroker{}, scope,
		opaqueFixedClock(now), event.EventID, receipt.SenderGrantID, receipt.Ciphertext); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("revoked capability published a reply: %v", err)
	}
}
