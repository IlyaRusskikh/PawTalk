package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestChargedRelayQueueSerializesDifferentReservationKinds(t *testing.T) {
	db, now, scope, codeLimits, issue := newFriendCodeFixture(t)
	addFriendCodeGrant(t, db, now, "sender-grant", "sender")
	bearer := issueTestFriendCode(t, db, scope, now, codeLimits, issue, nil)
	request := testFriendRequestEnvelope(now)
	device := DeviceEnvelope{
		DeviceEnvelopeAddress: DeviceEnvelopeAddress{
			DeviceEnvelopeKey: DeviceEnvelopeKey{SenderID: "sender", SenderDeviceID: "sender-device", EnvelopeID: "envelope-1"},
			RecipientID:       "recipient", RecipientDeviceID: "recipient-device",
		},
		SenderGrantID: "sender-grant", RecipientGrantID: "recipient-grant",
		ExpiresAt: now.Add(time.Minute), Ciphertext: []byte("second distinct encrypted envelope"),
	}
	limits := FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 4}
	capBytes := max(int64(len(request.Ciphertext)), int64(len(device.Ciphertext)))
	type result struct {
		kind string
		err  error
	}
	results := make(chan result, 2)
	go func() {
		err := grantTxn(context.Background(), db, func(tx *sql.Tx) error {
			_, err := ReserveFriendRequestChecked(context.Background(), tx, scope, now, bearer, limits, request,
				chargedQueueLimit(context.Background(), tx, scope, capBytes, int64(len(request.Ciphertext)), ErrFriendRequestQueueFull))
			return err
		})
		results <- result{"request", err}
	}()
	go func() {
		err := grantTxn(context.Background(), db, func(tx *sql.Tx) error {
			_, err := ReserveDeviceEnvelopeChecked(context.Background(), tx, scope, now, limits, device,
				chargedQueueLimit(context.Background(), tx, scope, capBytes, int64(len(device.Ciphertext)), ErrDeviceMailboxFull))
			return err
		})
		results <- result{"device", err}
	}()
	first, second := <-results, <-results
	if (first.err == nil) == (second.err == nil) {
		t.Fatalf("expected exactly one reservation, got %+v and %+v", first, second)
	}
	for _, item := range []result{first, second} {
		if item.err != nil && !errors.Is(item.err, ErrFriendRequestQueueFull) && !errors.Is(item.err, ErrDeviceMailboxFull) {
			t.Fatalf("%s failed for an unrelated reason: %v", item.kind, item.err)
		}
	}
	winner := first
	if winner.err != nil {
		winner = second
	}
	// An exact retry is allowed even after the operator lowers the cap below
	// the bytes already charged to that generation.
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		if winner.kind == "request" {
			admission, err := ReserveFriendRequestChecked(t.Context(), tx, scope, now, bearer, limits, request,
				chargedQueueLimit(t.Context(), tx, scope, 1, int64(len(request.Ciphertext)), ErrFriendRequestQueueFull))
			if err == nil && !admission.Duplicate {
				return errors.New("friend request retry was not recognized")
			}
			return err
		}
		_, err := ReserveDeviceEnvelopeChecked(t.Context(), tx, scope, now, limits, device,
			chargedQueueLimit(t.Context(), tx, scope, 1, int64(len(device.Ciphertext)), ErrDeviceMailboxFull))
		return err
	}); err != nil {
		t.Fatalf("exact retry after cap decrease: %v", err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		used, err := ChargedRelayQueuedBytes(t.Context(), tx, scope)
		if err != nil {
			return err
		}
		if used <= 0 || used > capBytes {
			t.Errorf("charged bytes after concurrent admission = %d, cap %d", used, capBytes)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func chargedQueueLimit(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, limit, additional int64, full error) CheckNewGrantWork {
	return func(string, string) error {
		used, err := ChargedRelayQueuedBytes(ctx, tx, scope)
		if err != nil {
			return err
		}
		if used > limit-additional {
			return full
		}
		return nil
	}
}

func TestChargedRelayQueueRetainsExpiredUntilExplicitRelease(t *testing.T) {
	fixture := newDeviceMailboxFixture(t)
	fixture.reserve(t, fixture.envelope, nil)
	read := func() int64 {
		t.Helper()
		var used int64
		if err := grantTxn(t.Context(), fixture.db, func(tx *sql.Tx) error {
			var err error
			used, err = ChargedRelayQueuedBytes(t.Context(), tx, fixture.scope)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return used
	}
	if got := read(); got != int64(len(fixture.envelope.Ciphertext)) {
		t.Fatalf("charged before expiry = %d", got)
	}
	// This row is past its expiry in a later runtime clock, but no verified
	// broker deletion has occurred. The accounting deliberately ignores time.
	fixture.now = fixture.envelope.ExpiresAt.Add(time.Second)
	if got := read(); got != int64(len(fixture.envelope.Ciphertext)) {
		t.Fatalf("expired but unreleased bytes = %d", got)
	}
	key := fixture.envelope.DeviceEnvelopeKey
	if _, err := fixture.db.ExecContext(t.Context(), `INSERT INTO relay_device_mailbox_released
		(relay_id,generation_id,sender_id,sender_device_id,envelope_id) VALUES(?,?,?,?,?)`,
		fixture.scope.RelayID, fixture.scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != 0 {
		t.Fatalf("released bytes remained charged: %d", got)
	}
}

func TestChargedRelayQueueIncludesOpaqueEventAndReceiptInSchemaTwo(t *testing.T) {
	db, now, scope, limits, event := opaquePrototypeFixture(t)
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE main.relay_policy_schema SET version=2 WHERE id=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, &publicationTestBroker{}, scope,
		opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil {
		t.Fatal(err)
	}
	receipt := OpaqueFriendReceiptEnvelope{EventID: event.EventID, ReceiptID: "receipt-1",
		SenderID: event.RecipientID, SenderDeviceID: event.RecipientDeviceID,
		SenderGrantID: "recipient-grant", RecipientID: event.SenderID,
		RecipientDeviceID: event.SenderDeviceID, ExpiresAt: event.ExpiresAt,
		Ciphertext: []byte("encrypted reverse receipt")}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		_, _, err := ReserveOpaqueFriendReceipt(t.Context(), tx, scope, now, limits, receipt)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := int64(len(event.Ciphertext) + len(receipt.Ciphertext))
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		used, err := ChargedRelayQueuedBytes(t.Context(), tx, scope)
		if err != nil || used != want {
			t.Errorf("charged opaque bytes = %d, want %d, err=%v", used, want, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// An untrusted TEMP table cannot hide charges in the main ledger.
	if _, err := db.ExecContext(t.Context(), `CREATE TEMP TABLE relay_friend_opaque_events
		(relay_id TEXT, generation_id TEXT, ciphertext_bytes INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		used, err := ChargedRelayQueuedBytes(t.Context(), tx, scope)
		if err != nil || used != want {
			t.Errorf("TEMP-shadow charged opaque bytes = %d, want %d, err=%v", used, want, err)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
