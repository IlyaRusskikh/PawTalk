package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"
)

type resolutionBrokerFixture struct {
	signalPreKeyClaimFixture
	key        FriendRequestInboxKey
	limits     FriendRequestQueueLimits
	expiresAt  time.Time
	ciphertext []byte
}

func newResolutionBrokerFixture(t *testing.T) resolutionBrokerFixture {
	t.Helper()
	f := newSignalPreKeyClaimFixture(t)
	limits := publicationTestQueue()
	limits.MaxRetainedReservations = 8
	claim := prepareFriendSettlement(t, f, "", 1)
	envelope := addressedFriendRequest(claim, f.now)
	original := reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, limits, envelope, nil)
	broker := &deviceCleanupBroker{}
	key := FriendRequestInboxKey{RequesterID: envelope.RequesterID, RequestID: envelope.RequestID}
	if _, err := PublishReservedFriendRequest(t.Context(), f.db, broker, f.scope, func() time.Time { return f.now }, envelope); err != nil {
		t.Fatal(err)
	}
	target := FriendRequestDeliveryTarget{RequesterID: key.RequesterID, RequestID: key.RequestID,
		RecipientID: envelope.RecipientID, RecipientDeviceID: envelope.RecipientDeviceID, RequireAddress: true}
	acknowledgeSettlement(t, f, target, f.issue.IssuerGrantID, sha256.Sum256(envelope.Ciphertext), nil)
	if released, err := ReconcileFriendRequest(t.Context(), f.db, broker, f.scope, f.now, key); !released || err != nil {
		t.Fatalf("release initial request = %t, %v", released, err)
	}
	expiresAt := f.now.Add(time.Minute)
	if expiresAt.After(original.ExpiresAt) {
		t.Fatal("fixture request expires before reverse packet")
	}
	return resolutionBrokerFixture{signalPreKeyClaimFixture: f, key: key, limits: limits,
		expiresAt: expiresAt, ciphertext: []byte("opaque reverse response")}
}

func (f resolutionBrokerFixture) reserve(t *testing.T) {
	t.Helper()
	err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		_, _, err := ReserveFriendResolution(t.Context(), tx, f.scope, f.now, f.key, f.limits, f.expiresAt, f.ciphertext)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (f resolutionBrokerFixture) read(t *testing.T) FriendResolutionRecord {
	t.Helper()
	row, err := loadFriendResolutionForCleanup(t.Context(), f.db, f.scope, f.key)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func TestRelayFriendResolutionBrokerRequiresExactCommittedBytes(t *testing.T) {
	f := newResolutionBrokerFixture(t)
	ctx := t.Context()
	clock := func() time.Time { return f.now }
	brokerKey := friendResolutionBrokerKey(f.scope, f.key)
	if brokerKey == friendRequestBrokerKey(f.scope, f.key.RequesterID, f.key.RequestID) {
		t.Fatal("response shares the original request's broker key")
	}
	broker := &publicationTestBroker{}
	if seq, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, f.key, f.ciphertext); seq != 0 ||
		err == nil || broker.lookups != 0 || broker.puts != 0 {
		t.Fatalf("publish before reverse reservation = %d, %v, broker calls %d/%d", seq, err, broker.lookups, broker.puts)
	}
	f.reserve(t)
	changed := bytes.Clone(f.ciphertext)
	changed[0] ^= 1
	if seq, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, f.key, changed); seq != 0 ||
		!errors.Is(err, ErrFriendRequestConflict) || broker.lookups != 0 || broker.puts != 0 {
		t.Fatalf("publish changed bytes = %d, %v", seq, err)
	}

	lost := errors.New("broker write response lost")
	unavailable := errors.New("broker readback unavailable")
	broker.putError, broker.lookupErrors = lost, map[int]error{2: unavailable}
	broker.firstLookup = func(context.Context) error {
		if used := f.db.Stats().InUse; used != 0 {
			t.Fatalf("broker called with %d SQLite connections in use", used)
		}
		return nil
	}
	if seq, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, f.key, f.ciphertext); seq != 0 ||
		!errors.Is(err, ErrFriendRequestBrokerPending) || !errors.Is(err, lost) || !errors.Is(err, unavailable) {
		t.Fatalf("unconfirmed publication = %d, %v", seq, err)
	}
	if row := f.read(t); row.Sequence != 0 {
		t.Fatalf("ambiguous publication committed a sequence: %+v", row)
	}
	seq, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, f.key, f.ciphertext)
	if err != nil || seq != 41 || broker.key != brokerKey || broker.puts != 1 {
		t.Fatalf("exact retry = %d, %v, writes %d", seq, err, broker.puts)
	}
	row := f.read(t)
	reader := &deliveryTestReader{t: t, key: brokerKey, bound: int64(len(f.ciphertext)),
		request: FriendRequestBrokerDelivery{Sequence: seq, Ciphertext: f.ciphertext, ExpiresAt: f.expiresAt}}
	if raw, err := ReadPublishedFriendResolution(ctx, reader, f.scope, f.key, row); err != nil || !bytes.Equal(raw, f.ciphertext) {
		t.Fatalf("fetch = %q, %v", raw, err)
	}
	reader.request.Ciphertext = changed
	if raw, err := ReadPublishedFriendResolution(ctx, reader, f.scope, f.key, row); raw != nil ||
		!errors.Is(err, ErrFriendRequestBrokerConflict) {
		t.Fatalf("fetch mismatched bytes = %q, %v", raw, err)
	}
}

func TestRelayFriendResolutionBrokerRechecksDeadlineAroundIO(t *testing.T) {
	for _, written := range []bool{false, true} {
		name := "before staging"
		if written {
			name = "before committing"
		}
		t.Run(name, func(t *testing.T) {
			f := newResolutionBrokerFixture(t)
			now := f.now
			broker := &publicationTestBroker{firstLookup: func(context.Context) error {
				now = f.expiresAt
				return nil
			}}
			if written {
				if err := broker.PutIfAbsent(t.Context(), friendResolutionBrokerKey(f.scope, f.key),
					f.ciphertext, f.expiresAt); err != nil {
					t.Fatal(err)
				}
			}
			f.reserve(t)
			puts := broker.puts
			if seq, err := PublishReservedFriendResolution(t.Context(), f.db, broker, f.scope,
				func() time.Time { return now }, f.key, f.ciphertext); seq != 0 || err == nil ||
				broker.puts != puts || f.read(t).Sequence != 0 {
				t.Fatalf("expired while reading broker = %d, %v (puts %d, previously %d)", seq, err, broker.puts, puts)
			}
		})
	}
}

func TestRelayFriendResolutionBrokerCleanupWaitsForConfirmedAbsence(t *testing.T) {
	f := newResolutionBrokerFixture(t)
	ctx := t.Context()
	f.reserve(t)
	clock := func() time.Time { return f.now }
	key := friendResolutionBrokerKey(f.scope, f.key)
	broker := &deviceCleanupBroker{unsettled: map[string]bool{key: true}}
	seq, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, f.key, f.ciphertext)
	if err != nil || seq != 41 {
		t.Fatalf("publish = %d, %v", seq, err)
	}
	if changed, err := ReconcileFriendResolution(ctx, f.db, broker, f.scope, f.now, f.key); err != nil ||
		changed || len(broker.deletes) != 0 {
		t.Fatalf("premature cleanup = %t, %v", changed, err)
	}
	if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		_, err := AcknowledgeFriendResolution(ctx, tx, f.scope, f.now, f.key, sha256.Sum256(f.ciphertext))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	reader := &deliveryTestReader{t: t}
	if raw, err := ReadPublishedFriendResolution(ctx, reader, f.scope, f.key, f.read(t)); raw != nil ||
		!errors.Is(err, ErrFriendRequestDeliveryDenied) || reader.calls != 0 {
		t.Fatalf("acknowledged fetch = %q, %v; broker called %d times", raw, err, reader.calls)
	}
	if changed, err := ReconcileFriendResolution(ctx, f.db, broker, f.scope, f.now, f.key); changed ||
		!errors.Is(err, ErrFriendRequestBrokerPending) || len(broker.deletes) != 1 || f.read(t).Released {
		t.Fatalf("unconfirmed cleanup = %t, %v; deletes %d", changed, err, len(broker.deletes))
	}
	delete(broker.unsettled, key)
	if changed, err := ReconcileFriendResolution(ctx, f.db, broker, f.scope, f.now, f.key); !changed || err != nil || !f.read(t).Released {
		t.Fatalf("confirmed cleanup = %t, %v", changed, err)
	}
	if changed, err := ReconcileFriendResolution(ctx, f.db, broker, f.scope, f.now, f.key); changed || err != nil || len(broker.deletes) != 1 {
		t.Fatalf("duplicate cleanup = %t, %v; deletes %d", changed, err, len(broker.deletes))
	}
	lookups := len(broker.lookups)
	if replay, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, f.key, f.ciphertext); replay != seq ||
		err != nil || len(broker.lookups) != lookups || broker.puts != 1 {
		t.Fatalf("acknowledged retry = %d, %v; broker was touched", replay, err)
	}
}

func TestRelayFriendResolutionBrokerRetiresExpiredAmbiguousPublication(t *testing.T) {
	f := newResolutionBrokerFixture(t)
	ctx := t.Context()
	f.reserve(t)
	key := friendResolutionBrokerKey(f.scope, f.key)
	broker := &deviceCleanupBroker{}
	// Write the broker payload without recording its sequence, as when
	// publication succeeded just before the publisher lost its reply.
	if err := broker.PutIfAbsent(ctx, key, f.ciphertext, f.expiresAt); err != nil {
		t.Fatal(err)
	}
	if changed, err := ReconcileFriendResolution(ctx, f.db, broker, f.scope, f.expiresAt, f.key); !changed || err != nil {
		t.Fatalf("expired cleanup = %t, %v", changed, err)
	}
	row := f.read(t)
	if !row.Released || row.Acknowledged || row.Sequence != 0 || len(broker.deletes) != 1 ||
		len(broker.confirmed) != 1 || broker.confirmed[0].expected.Sequence != 41 {
		t.Fatalf("expired cleanup lost exact retirement: %+v, deletes %+v, absence %+v", row, broker.deletes, broker.confirmed)
	}
	// Using an earlier decision time still cannot recreate the released key.
	if seq, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope,
		func() time.Time { return f.now }, f.key, f.ciphertext); seq != 0 || err == nil || broker.puts != 1 {
		t.Fatalf("released unacknowledged retry = %d, %v; writes %d", seq, err, broker.puts)
	}
}

func TestRelayFriendResolutionCleanupSweepAdvancesPastConflict(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	clock := func() time.Time { return f.now }
	broker := &deviceCleanupBroker{}
	limits := publicationTestQueue()
	limits.MaxReservations, limits.MaxReservedBytes, limits.MaxRetainedReservations = 4, 512, 4

	add := func(request string, preKey uint32, replyLifetime time.Duration, acknowledge bool) FriendRequestInboxKey {
		t.Helper()
		claim := prepareFriendSettlement(t, f, request, preKey)
		original := addressedFriendRequest(claim, f.now)
		reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, limits, original, nil)
		if _, err := PublishReservedFriendRequest(ctx, f.db, broker, f.scope, clock, original); err != nil {
			t.Fatal(err)
		}
		key := FriendRequestInboxKey{RequesterID: original.RequesterID, RequestID: original.RequestID}
		acknowledgeSettlement(t, f, FriendRequestDeliveryTarget{RequesterID: key.RequesterID, RequestID: key.RequestID,
			RecipientID: original.RecipientID, RecipientDeviceID: original.RecipientDeviceID, RequireAddress: true},
			f.issue.IssuerGrantID, sha256.Sum256(original.Ciphertext), nil)
		if released, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); !released || err != nil {
			t.Fatalf("cleanup original = %t, %v", released, err)
		}
		reply := []byte("opaque synthetic reverse response")
		if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
			_, _, err := ReserveFriendResolution(ctx, tx, f.scope, f.now, key, limits, f.now.Add(replyLifetime), reply)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, key, reply); err != nil {
			t.Fatal(err)
		}
		if acknowledge {
			if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
				_, err := AcknowledgeFriendResolution(ctx, tx, f.scope, f.now, key, sha256.Sum256(reply))
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		return key
	}

	first := add("a", 1, 50*time.Second, true)
	second := add("b", 2, 10*time.Second, false)
	badKey := friendResolutionBrokerKey(f.scope, first)
	bad := broker.records[badKey]
	bad.CiphertextDigest[0] ^= 1
	broker.records[badKey] = bad

	var sweep FriendResolutionCleanupSweep
	verify := func(context.Context, *sql.Tx) error { return nil }
	authorize := func() error { return nil }
	run := func(now time.Time, want FriendRequestInboxKey, wantErr error) {
		t.Helper()
		var wantLookups []string
		var wantCount int
		if want != (FriendRequestInboxKey{}) {
			key := friendResolutionBrokerKey(f.scope, want)
			wantLookups = append(wantLookups, key)
			if wantErr == nil {
				wantCount++
				wantLookups = append(wantLookups, key)
			}
		}
		before := len(broker.lookups)
		count, err := sweep.Reconcile(ctx, f.db, broker, f.scope, func() time.Time { return now }, 1, verify, authorize)
		lookups := broker.lookups[before:]
		if count != wantCount || !errors.Is(err, wantErr) || !slices.Equal(lookups, wantLookups) {
			t.Fatalf("batch of one: released=%d, err=%v, broker looked up %+v; want %d, %v, %+v",
				count, err, lookups, wantCount, wantErr, wantLookups)
		}
	}

	if count, err := sweep.Reconcile(ctx, f.db, broker, f.scope, clock, maxFriendRequestCleanupBatch+1, verify, authorize); count != 0 ||
		!errors.Is(err, ErrFriendResolutionUnavailable) {
		t.Fatalf("oversized sweep: released=%d, err=%v", count, err)
	}
	run(f.now, first, ErrFriendRequestBrokerConflict)
	third := add("c", 3, 50*time.Second, true)
	expiry := f.now.Add(10 * time.Second)
	run(expiry, second, nil)
	run(expiry, FriendRequestInboxKey{}, nil)
	run(expiry, first, ErrFriendRequestBrokerConflict)
	run(expiry, third, nil)

	for _, row := range []struct {
		key      FriendRequestInboxKey
		ack      bool
		released bool
	}{{first, true, false}, {second, false, true}, {third, true, true}} {
		record, err := loadFriendResolutionForCleanup(ctx, f.db, f.scope, row.key)
		_, bytesRemain := broker.records[friendResolutionBrokerKey(f.scope, row.key)]
		if err != nil || record.Acknowledged != row.ack || record.Released != row.released || bytesRemain == row.released {
			t.Fatalf("reply %+v = %+v, bytes remain %t, err %v", row.key, record, bytesRemain, err)
		}
	}
}
