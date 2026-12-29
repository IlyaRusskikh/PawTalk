package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"
)

type opaquePrototypeBroker struct {
	sequence  uint64
	records   map[string]BrokerFriendRequest
	bytes     map[string][]byte
	beforeGet func()
	gets      int
}

func (b *opaquePrototypeBroker) Lookup(_ context.Context, key string) (*BrokerFriendRequest, error) {
	if row, ok := b.records[key]; ok {
		return &row, nil
	}
	return nil, nil
}

func (b *opaquePrototypeBroker) PutIfAbsent(_ context.Context, key string, ciphertext []byte, expires time.Time) error {
	if _, exists := b.records[key]; exists {
		return ErrOpaqueFriendConflict
	}
	if b.records == nil {
		b.records = make(map[string]BrokerFriendRequest)
		b.bytes = make(map[string][]byte)
	}
	b.sequence++
	b.bytes[key] = bytes.Clone(ciphertext)
	b.records[key] = BrokerFriendRequest{Sequence: b.sequence, CiphertextDigest: sha256.Sum256(ciphertext),
		CiphertextBytes: int64(len(ciphertext)), ExpiresAt: expires}
	return nil
}

func (b *opaquePrototypeBroker) Get(_ context.Context, key string, sequence uint64, maxBytes int64) (*FriendRequestBrokerDelivery, error) {
	b.gets++
	if b.beforeGet != nil {
		b.beforeGet()
	}
	row, ok := b.records[key]
	if !ok || row.Sequence != sequence || row.CiphertextBytes > maxBytes {
		return nil, nil
	}
	return &FriendRequestBrokerDelivery{Sequence: row.Sequence, Ciphertext: bytes.Clone(b.bytes[key]), ExpiresAt: row.ExpiresAt}, nil
}

func TestOpaqueFriendPrototypeOutOfOrderInboxFetchAckAndReopen(t *testing.T) {
	db, now, scope, limits, env := opaquePrototypeFixture(t)
	broker := &opaquePrototypeBroker{}
	// The transport has no semantic discriminator. z arrives before a; the
	// receiver's Signal layer, not this Relay, must interpret their plaintext.
	first := env
	first.EventID = "z-event"
	first.Ciphertext = []byte("opaque-packet-z")
	second := env
	second.EventID = "a-event"
	second.Ciphertext = []byte("opaque-packet-a")
	for _, event := range []OpaqueFriendEnvelope{first, second} {
		if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
			t.Fatal(err)
		}
		if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	list := func(after OpaqueFriendPrototypeCursor) []OpaqueFriendPrototypeInboxItem {
		var items []OpaqueFriendPrototypeInboxItem
		err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			var err error
			items, _, err = ListOpaqueFriendPrototypeEventsForDevice(t.Context(), tx, scope, now,
				env.RecipientID, env.RecipientDeviceID, "recipient-grant", after)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	items := list(OpaqueFriendPrototypeCursor{})
	if len(items) != 2 || items[0].EventID != "z-event" || items[1].EventID != "a-event" ||
		items[0].RequestID != env.RequestID || items[1].RequestID != env.RequestID ||
		items[0].Sequence >= items[1].Sequence {
		t.Fatalf("arrival order not preserved: %+v", items)
	}
	target := FriendRequestDeliveryTarget{RequesterID: env.SenderID, RequestID: first.EventID,
		RecipientID: env.RecipientID, RecipientDeviceID: env.RecipientDeviceID, RequireAddress: true}
	gate := &deliveryTestGate{scope: scope, device: env.RecipientDeviceID, holdFor: time.Second * 5,
		authority: FriendRequestRecipientAuthority{GrantID: "recipient-grant", ExpiresAt: now.Add(time.Hour)}}
	var got []byte
	err := DispatchOpaqueFriendPrototypeEvent(t.Context(), db, broker, gate, scope, func() time.Time { return now }, target,
		func(_ context.Context, packet []byte, _ time.Time) error { got = bytes.Clone(packet); return nil })
	if err != nil || !bytes.Equal(got, first.Ciphertext) || gate.holds != 1 || gate.releases != 1 {
		t.Fatalf("exact-device fetch: err=%v got=%v holds=%d releases=%d", err, bytes.Equal(got, first.Ciphertext), gate.holds, gate.releases)
	}
	wrong := target
	wrong.RecipientDeviceID = opaqueDevice('c')
	if err := DispatchOpaqueFriendPrototypeEvent(t.Context(), db, broker, gate, scope, func() time.Time { return now }, wrong,
		func(context.Context, []byte, time.Time) error { return nil }); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("wrong-device fetch=%v", err)
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return AcknowledgeOpaqueFriendPrototypeTransport(t.Context(), tx, scope, now, target, "recipient-grant", sha256.Sum256([]byte("wrong")))
	}); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("wrong-digest ack=%v", err)
	}
	for retry := 0; retry < 2; retry++ {
		if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			return AcknowledgeOpaqueFriendPrototypeTransport(t.Context(), tx, scope, now, target, "recipient-grant", sha256.Sum256(first.Ciphertext))
		}); err != nil {
			t.Fatalf("exact ack retry %d: %v", retry, err)
		}
	}
	items = list(OpaqueFriendPrototypeCursor{})
	if len(items) != 1 || items[0].EventID != "a-event" {
		t.Fatalf("ack changed wrong event: %+v", items)
	}
	var retained, charged int64
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*),COALESCE(SUM(ciphertext_bytes),0)
		FROM relay_friend_opaque_events WHERE relay_id=? AND generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&retained, &charged); err != nil ||
		retained != 2 || charged != int64(len(first.Ciphertext)+len(second.Ciphertext)) {
		t.Fatalf("transport ack released retained quota: rows=%d bytes=%d err=%v", retained, charged, err)
	}
	if err := DispatchOpaqueFriendPrototypeEvent(t.Context(), db, broker, gate, scope, func() time.Time { return now }, target,
		func(context.Context, []byte, time.Time) error { return nil }); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("acknowledged packet fetched again=%v", err)
	}
	var fileSeq int
	var name, path string
	if err := db.QueryRowContext(t.Context(), `PRAGMA database_list`).Scan(&fileSeq, &name, &path); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openGrantTestDB(t, path)
	items = list(OpaqueFriendPrototypeCursor{})
	if len(items) != 1 || items[0].EventID != "a-event" {
		t.Fatalf("ack not durable: %+v", items)
	}
}

func TestOpaqueFriendPrototypeFetchRechecksAfterBrokerAndRevokedAck(t *testing.T) {
	db, now, scope, limits, env := opaquePrototypeFixture(t)
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, env); err != nil {
		t.Fatal(err)
	}
	broker := &opaquePrototypeBroker{}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now), env.EventID, env.Ciphertext); err != nil {
		t.Fatal(err)
	}
	target := FriendRequestDeliveryTarget{RequesterID: env.SenderID, RequestID: env.EventID,
		RecipientID: env.RecipientID, RecipientDeviceID: env.RecipientDeviceID, RequireAddress: true}
	gate := &deliveryTestGate{scope: scope, device: env.RecipientDeviceID, holdFor: time.Second * 5,
		authority: FriendRequestRecipientAuthority{GrantID: "recipient-grant", ExpiresAt: now.Add(time.Hour)}}
	broker.beforeGet = func() { gate.disabled = true }
	sent := false
	err := DispatchOpaqueFriendPrototypeEvent(t.Context(), db, broker, gate, scope, func() time.Time { return now }, target,
		func(context.Context, []byte, time.Time) error { sent = true; return nil })
	if !errors.Is(err, ErrOpaqueFriendDenied) || sent || broker.gets != 1 || gate.releases != 1 {
		t.Fatalf("lost recipient authority: err=%v sent=%v reads=%d releases=%d", err, sent, broker.gets, gate.releases)
	}
	gate.disabled = false
	revokeTestGrant(t, db, now.Add(time.Second), Revocation{GrantID: "recipient-grant"}, nil)
	err = grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return AcknowledgeOpaqueFriendPrototypeTransport(t.Context(), tx, scope, now.Add(2*time.Second),
			target, "recipient-grant", sha256.Sum256(env.Ciphertext))
	})
	if !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("ack after revoke=%v", err)
	}
}

func TestOpaqueFriendPrototypeConcurrentReserveDuringFetch(t *testing.T) {
	db, now, scope, limits, first := opaquePrototypeFixture(t)
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, first); err != nil {
		t.Fatal(err)
	}
	broker := &opaquePrototypeBroker{}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now), first.EventID, first.Ciphertext); err != nil {
		t.Fatal(err)
	}
	second := first
	second.EventID = "later-event"
	second.Ciphertext = []byte("later opaque bytes")
	var concurrentErr error
	broker.beforeGet = func() {
		broker.beforeGet = nil
		_, _, concurrentErr = reserveOpaqueFixture(t, db, scope, now, limits, second)
		if concurrentErr == nil {
			_, concurrentErr = PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope, opaqueFixedClock(now), second.EventID, second.Ciphertext)
		}
	}
	target := FriendRequestDeliveryTarget{RequesterID: first.SenderID, RequestID: first.EventID,
		RecipientID: first.RecipientID, RecipientDeviceID: first.RecipientDeviceID, RequireAddress: true}
	gate := &deliveryTestGate{scope: scope, device: first.RecipientDeviceID, holdFor: time.Second * 5,
		authority: FriendRequestRecipientAuthority{GrantID: "recipient-grant", ExpiresAt: now.Add(time.Hour)}}
	var got []byte
	err := DispatchOpaqueFriendPrototypeEvent(t.Context(), db, broker, gate, scope, func() time.Time { return now }, target,
		func(_ context.Context, packet []byte, _ time.Time) error { got = bytes.Clone(packet); return nil })
	if err != nil || concurrentErr != nil || !bytes.Equal(got, first.Ciphertext) {
		t.Fatalf("interleaved reserve/fetch: fetch=%v concurrent=%v original=%v", err, concurrentErr, bytes.Equal(got, first.Ciphertext))
	}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		items, _, err := ListOpaqueFriendPrototypeEventsForDevice(t.Context(), tx, scope, now, first.RecipientID,
			first.RecipientDeviceID, "recipient-grant", OpaqueFriendPrototypeCursor{})
		if err != nil {
			return err
		}
		if len(items) != 2 || items[0].EventID != first.EventID || items[1].EventID != second.EventID {
			t.Fatalf("interleaved inbox=%+v", items)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOpaqueFriendPrototypeInboxAdvancesPastRevokedSenderWithoutHidingLaterEvent(t *testing.T) {
	db, now, scope, limits, first := opaquePrototypeFixture(t)
	limits.MaxRetainedEvents = opaqueFriendPrototypeScanLimit + 2
	limits.MaxEventsPerCapability = opaqueFriendPrototypeScanLimit + 1
	limits.MaxReservedBytes = 8192
	addFriendCodeGrant(t, db, now, "sender-b-grant", "sender-b")
	secret := []byte("abcdef0123456789abcdef0123456789")
	second := first
	second.SenderID = "sender-b"
	second.SenderDeviceID = opaqueDevice('c')
	second.SenderGrantID = "sender-b-grant"
	second.Capability = base64.RawURLEncoding.EncodeToString(secret)
	second.EventID = "b-valid"
	second.Ciphertext = []byte("opaque Signal packet b")
	cap := OpaqueFriendCapability{RequestID: second.RequestID, SenderID: second.SenderID, SenderDeviceID: second.SenderDeviceID,
		SenderGrantID: second.SenderGrantID, RecipientID: second.RecipientID,
		RecipientDeviceID: second.RecipientDeviceID, RecipientGrantID: "recipient-grant",
		SecretDigest: sha256.Sum256(secret), ExpiresAt: now.Add(30 * time.Minute)}
	if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
		return RecordOpaqueFriendPrototypeCapability(t.Context(), tx, scope, now, limits, cap)
	}); err != nil {
		t.Fatal(err)
	}
	broker := &opaquePrototypeBroker{}
	for i := 0; i < opaqueFriendPrototypeScanLimit; i++ {
		event := first
		event.EventID = fmt.Sprintf("a-%02d", i)
		event.Ciphertext = []byte(fmt.Sprintf("opaque Signal packet a-%02d", i))
		if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, event); err != nil {
			t.Fatal(err)
		}
		if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
			opaqueFixedClock(now), event.EventID, event.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := reserveOpaqueFixture(t, db, scope, now, limits, second); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishOpaqueFriendPrototypeEvent(t.Context(), db, broker, scope,
		opaqueFixedClock(now), second.EventID, second.Ciphertext); err != nil {
		t.Fatal(err)
	}
	list := func(at time.Time, after OpaqueFriendPrototypeCursor) ([]OpaqueFriendPrototypeInboxItem, *OpaqueFriendPrototypeCursor) {
		t.Helper()
		var items []OpaqueFriendPrototypeInboxItem
		var next *OpaqueFriendPrototypeCursor
		if err := grantTxn(t.Context(), db, func(tx *sql.Tx) error {
			var err error
			items, next, err = ListOpaqueFriendPrototypeEventsForDevice(t.Context(), tx, scope,
				at, first.RecipientID, first.RecipientDeviceID,
				"recipient-grant", after)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return items, next
	}
	visible, visibleNext := list(now, OpaqueFriendPrototypeCursor{})
	if len(visible) != OpaqueFriendPrototypePageLimit || visibleNext == nil ||
		visibleNext.Sequence != OpaqueFriendPrototypePageLimit {
		t.Fatalf("visible page boundary: count=%d next=%+v", len(visible), visibleNext)
	}
	visible, visibleNext = list(now, *visibleNext)
	if len(visible) != OpaqueFriendPrototypePageLimit || visibleNext == nil ||
		visibleNext.Sequence != 2*OpaqueFriendPrototypePageLimit {
		t.Fatalf("second visible page boundary: count=%d next=%+v", len(visible), visibleNext)
	}
	revokeTestGrant(t, db, now.Add(time.Second), Revocation{GrantID: first.SenderGrantID}, nil)
	items, next := list(now.Add(2*time.Second), OpaqueFriendPrototypeCursor{})
	if len(items) != 0 || next == nil || next.Sequence != opaqueFriendPrototypeScanLimit {
		t.Fatalf("bounded revoked-sender page: items=%d next=%+v", len(items), next)
	}
	items, next = list(now.Add(2*time.Second), *next)
	if len(items) != 1 || items[0].EventID != second.EventID || items[0].SenderID != second.SenderID || next != nil {
		t.Fatalf("later valid sender hidden: items=%+v next=%+v", items, next)
	}
}
