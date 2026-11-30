package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"math"
	"testing"
	"time"
)

func TestRelayFirstContactBrokerCapacityUsesBothExistingLimits(t *testing.T) {
	budget := FirstContactBrokerBudget{MaxEnvelopeBytes: 128, MaxReservedBytes: 512,
		MaxReservations: 3, MaxRetainedReservations: 2, Resolutions: true}
	records, size, err := budget.Capacity(64, 32)
	if err != nil || records != 6 || size != 896 {
		t.Fatalf("bounded old/addressed mix plus responses = %d records, %d bytes, %v", records, size, err)
	}
	budget.Resolutions = false
	budget.MaxRetainedReservations = 5
	records, size, err = budget.Capacity(64, 32)
	if err != nil || records != 5 || size != 864 {
		t.Fatalf("bounded addressed requests = %d records, %d bytes, %v", records, size, err)
	}
	budget.MaxReservedBytes = math.MaxInt64
	if _, _, err := budget.Capacity(64, 32); !errors.Is(err, ErrFriendRequestJournal) {
		t.Fatalf("byte overflow did not fail closed: %v", err)
	}
}

func TestRelayFirstContactBrokerCheckpointMatchesRequestAndResolution(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	clock := func() time.Time { return f.now }
	limits := publicationTestQueue()
	budget := FirstContactBrokerBudget{MaxEnvelopeBytes: limits.MaxEnvelopeBytes, MaxReservedBytes: limits.MaxReservedBytes,
		MaxReservations: limits.MaxReservations, Resolutions: true}
	if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		return ProvisionFirstContactBrokerBudget(ctx, tx, f.scope, budget)
	}); err != nil {
		t.Fatal(err)
	}
	claim := prepareFriendSettlement(t, f, "", 1)
	request := addressedFriendRequest(claim, f.now)
	admission := reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, limits, request, nil)
	key := FriendRequestInboxKey{RequesterID: request.RequesterID, RequestID: request.RequestID}
	forward, reverse := friendRequestBrokerKey(f.scope, key.RequesterID, key.RequestID), friendResolutionBrokerKey(f.scope, key)
	broker := &deviceCleanupBroker{}
	terminal := make(map[string]BrokerFriendRequest)
	lookup := func(ctx context.Context, key string) (*BrokerFriendRequest, bool, error) {
		if marker, ok := terminal[key]; ok {
			return &marker, true, nil
		}
		row, err := broker.Lookup(ctx, key)
		return row, false, err
	}
	verify := func(want uint64, wantErr error) {
		t.Helper()
		var matches uint64
		err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
			var err error
			matches, err = VerifyFirstContactBrokerCheckpoint(ctx, tx, f.scope, budget, lookup)
			return err
		})
		if matches != want || !errors.Is(err, wantErr) {
			t.Fatalf("matched %d: %v, want %d: %v", matches, err, want, wantErr)
		}
	}
	verify(0, nil)
	if err := broker.PutIfAbsent(ctx, forward, request.Ciphertext, admission.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	verify(0, ErrFriendRequestJournal) // stored, publication not committed
	if _, err := PublishReservedFriendRequest(ctx, f.db, broker, f.scope, clock, request); err != nil {
		t.Fatal(err)
	}
	verify(1, nil)
	expires := acknowledgeSettlement(t, f, FriendRequestDeliveryTarget{RequesterID: key.RequesterID, RequestID: key.RequestID,
		RecipientID: request.RecipientID, RecipientDeviceID: request.RecipientDeviceID, RequireAddress: true},
		f.issue.IssuerGrantID, sha256.Sum256(request.Ciphertext), nil)
	if changed, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); err != nil || !changed {
		t.Fatalf("cleanup request: %t %v", changed, err)
	}
	terminal[forward] = broker.confirmed[0].expected
	verify(1, nil)
	response := []byte("test resolution ciphertext")
	if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		_, _, err := ReserveFriendResolution(ctx, tx, f.scope, f.now, key, limits, expires, response)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	verify(1, nil)
	if _, err := PublishReservedFriendResolution(ctx, f.db, broker, f.scope, clock, key, response); err != nil {
		t.Fatal(err)
	}
	verify(2, nil)
	bad := broker.records[reverse]
	bad.CiphertextDigest[0] ^= 1
	broker.records[reverse] = bad
	verify(0, ErrFriendRequestJournal)
}
