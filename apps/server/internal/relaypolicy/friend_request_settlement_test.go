package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func prepareFriendSettlement(t *testing.T, f signalPreKeyClaimFixture, request string, preKey uint32) SignalPreKeyClaim {
	t.Helper()
	claim := f.claim
	if request != "" {
		issue := f.issue
		issue.CodeID = "code-" + request
		claim.RequestID = strings.Repeat(request, 64)
		claim.FriendCode = issueTestFriendCode(t, f.db, f.scope, f.now, f.limit, issue, nil)
	}
	f.publish(t, claim.RecipientDeviceID, claim.RecipientRosterHead, preKey, f.now.Add(5*time.Minute))
	if got, err := f.claimAt(t, f.now, claim); err != nil || !got.Inserted {
		t.Fatalf("claim inserted = %t, %v", got.Inserted, err)
	}
	return claim
}

func acknowledgeSettlement(t *testing.T, f signalPreKeyClaimFixture, target FriendRequestDeliveryTarget,
	grantID string, digest [32]byte, want error) time.Time {
	t.Helper()
	var expires time.Time
	err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		var err error
		expires, err = AcknowledgeFriendRequest(t.Context(), tx, f.scope, f.now, target, grantID, digest)
		return err
	})
	if !errors.Is(err, want) || (err != nil && !expires.IsZero()) {
		t.Fatalf("ack = %v, %v; want error %v", expires, err, want)
	}
	return expires
}

func verifyFriendSettlement(t *testing.T, f signalPreKeyClaimFixture, key FriendRequestInboxKey,
	acknowledged, released bool) {
	t.Helper()
	err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		got, err := readFriendRequestSettlement(t.Context(), tx, f.scope, key)
		if err != nil || got != (friendRequestSettlement{acknowledged: acknowledged, released: released}) {
			t.Fatalf("settlement = %+v, %v; want ack=%t release=%t", got, err, acknowledged, released)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRelayFriendRequestSettlementReleasesOnlyConfirmedBrokerAbsence(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	clock := func() time.Time { return f.now }
	limits := publicationTestQueue()
	limits.MaxRetainedReservations = 2
	claim := prepareFriendSettlement(t, f, "", 1)
	envelope := addressedFriendRequest(claim, f.now)
	reservation := reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, limits, envelope, nil)
	key := FriendRequestInboxKey{RequesterID: envelope.RequesterID, RequestID: envelope.RequestID}
	target := FriendRequestDeliveryTarget{RequesterID: key.RequesterID, RequestID: key.RequestID,
		RecipientID: envelope.RecipientID, RecipientDeviceID: envelope.RecipientDeviceID, RequireAddress: true}
	digest := sha256.Sum256(envelope.Ciphertext)
	acknowledgeSettlement(t, f, target, f.issue.IssuerGrantID, digest, ErrFriendRequestNotPublished)
	broker := &deviceCleanupBroker{unsettled: make(map[string]bool)}
	sequence, err := PublishReservedFriendRequest(ctx, f.db, broker, f.scope, clock, envelope)
	if err != nil || sequence != 41 {
		t.Fatalf("publish = %d, %v", sequence, err)
	}
	if changed, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); changed || err != nil {
		t.Fatalf("premature reconcile = %t, %v", changed, err)
	}
	sibling := target
	sibling.RecipientDeviceID = strings.Repeat("7", 64)
	acknowledgeSettlement(t, f, sibling, f.issue.IssuerGrantID, digest, ErrFriendRequestDeliveryDenied)
	acknowledgeSettlement(t, f, target, "other-grant", digest, ErrFriendRequestDeliveryDenied)
	acknowledgeSettlement(t, f, target, f.issue.IssuerGrantID, sha256.Sum256([]byte("another packet")), ErrFriendRequestDeliveryDenied)
	verifyFriendSettlement(t, f, key, false, false)
	for range 2 {
		if expires := acknowledgeSettlement(t, f, target, f.issue.IssuerGrantID, digest, nil); !expires.Equal(reservation.ExpiresAt) {
			t.Fatalf("ack expiry = %v, want %v", expires, reservation.ExpiresAt)
		}
	}

	err = grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		if _, _, err := ReadPublishedFriendRequestAddress(ctx, tx, f.scope, f.now, target, f.issue.IssuerGrantID); !errors.Is(err, ErrFriendRequestDeliveryDenied) {
			t.Fatalf("acknowledged metadata exposure: %v", err)
		}
		items, next, err := ListPublishedFriendRequestsForDevice(ctx, tx, f.scope, f.now,
			target.RecipientID, target.RecipientDeviceID, f.issue.IssuerGrantID, FriendRequestInboxKey{})
		if err != nil || len(items) != 0 || next != nil {
			t.Fatalf("acknowledged list exposure: %v, %v, %v", items, next, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := &deliveryTestReader{t: t}
	gate := &deliveryTestGate{scope: f.scope, device: target.RecipientDeviceID, holdFor: time.Second,
		authority: FriendRequestRecipientAuthority{GrantID: f.issue.IssuerGrantID, ExpiresAt: f.now.Add(time.Hour)}}
	if err := DispatchPublishedFriendRequest(ctx, f.db, reader, gate, f.scope, clock, target,
		func(context.Context, []byte, time.Time) error { t.Fatal("settled ciphertext leaked"); return nil }); !errors.Is(err, ErrFriendRequestDeliveryDenied) || reader.calls != 0 {
		t.Fatalf("settled delivery = %v, broker calls %d", err, reader.calls)
	}

	brokerKey := friendRequestBrokerKey(f.scope, key.RequesterID, key.RequestID)
	original := broker.records[brokerKey]
	conflict := original
	conflict.Sequence++
	broker.records[brokerKey] = conflict
	if changed, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); changed || !errors.Is(err, ErrFriendRequestBrokerConflict) ||
		len(broker.deletes) != 0 {
		t.Fatalf("conflicting broker record = %t, %v, deletes=%d", changed, err, len(broker.deletes))
	}
	broker.records[brokerKey], broker.unsettled[brokerKey] = original, true
	if changed, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); changed || !errors.Is(err, ErrFriendRequestBrokerPending) ||
		len(broker.deletes) != 1 {
		t.Fatalf("unconfirmed absence = %t, %v, deletes=%d", changed, err, len(broker.deletes))
	}
	verifyFriendSettlement(t, f, key, true, false)
	secondClaim := prepareFriendSettlement(t, f, "8", 2)
	second := addressedFriendRequest(secondClaim, f.now)
	reserveTestFriendRequest(t, f.db, f.scope, f.now, secondClaim.FriendCode, limits, second, ErrFriendRequestQueueFull)

	calls := len(broker.lookups)
	reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, limits, envelope, nil)
	if accepted, err := PublishReservedFriendRequest(ctx, f.db, broker, f.scope, clock, envelope); accepted != sequence || err != nil || len(broker.lookups) != calls {
		t.Fatalf("lost acceptance replay touched broker: seq=%d, %v, lookups=%d", accepted, err, len(broker.lookups))
	}
	delete(broker.unsettled, brokerKey)
	if changed, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); !changed || err != nil {
		t.Fatalf("confirmed absence = %t, %v", changed, err)
	}
	verifyFriendSettlement(t, f, key, true, true)
	acknowledgeSettlement(t, f, target, f.issue.IssuerGrantID, digest, nil)
	if changed, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); changed || err != nil {
		t.Fatalf("duplicate cleanup = %t, %v", changed, err)
	}
	reserveTestFriendRequest(t, f.db, f.scope, f.now, secondClaim.FriendCode, limits, second, nil)
}

func TestRelayFriendRequestSettlementTTLAndSweepRetainReplayEvidence(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	limits := publicationTestQueue()
	limits.MaxReservations, limits.MaxRetainedReservations = 2, 2
	firstClaim := prepareFriendSettlement(t, f, "", 1)
	first := addressedFriendRequest(firstClaim, f.now)
	a := reserveTestFriendRequest(t, f.db, f.scope, f.now, firstClaim.FriendCode, limits, first, nil)
	secondClaim := prepareFriendSettlement(t, f, "8", 2)
	second := addressedFriendRequest(secondClaim, f.now)
	reserveTestFriendRequest(t, f.db, f.scope, f.now, secondClaim.FriendCode, limits, second, nil)
	firstKey := FriendRequestInboxKey{RequesterID: first.RequesterID, RequestID: first.RequestID}
	secondKey := FriendRequestInboxKey{RequesterID: second.RequesterID, RequestID: second.RequestID}
	key := friendRequestBrokerKey(f.scope, firstKey.RequesterID, firstKey.RequestID)
	// The broker accepted a write whose sequence SQLite never observed.
	broker := &deviceCleanupBroker{unsettled: map[string]bool{key: true}}
	if err := broker.PutIfAbsent(ctx, key, first.Ciphertext, a.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	var sweep FriendRequestCleanupSweep
	after := f.now.Add(2 * time.Minute)
	if count, err := sweep.Reconcile(ctx, f.db, broker, f.scope, after, 1); count != 0 || !errors.Is(err, ErrFriendRequestBrokerPending) {
		t.Fatalf("first failed candidate = %d, %v", count, err)
	}
	if len(broker.deletes) != 1 || broker.deletes[0].sequence != 41 {
		t.Fatal("cleanup did not bind the previously unobserved sequence")
	}
	if count, err := sweep.Reconcile(ctx, f.db, broker, f.scope, after, 1); count != 1 || err != nil {
		t.Fatalf("advanced to second candidate = %d, %v", count, err)
	}
	verifyFriendSettlement(t, f, firstKey, false, false)
	verifyFriendSettlement(t, f, secondKey, false, true)
	if count, err := sweep.Reconcile(ctx, f.db, broker, f.scope, after, 1); count != 0 || err != nil {
		t.Fatalf("completed sweep = %d, %v", count, err)
	}
	delete(broker.unsettled, key)
	if count, err := sweep.Reconcile(ctx, f.db, broker, f.scope, after, 1); count != 1 || err != nil {
		t.Fatalf("next sweep retries first = %d, %v", count, err)
	}
	verifyFriendSettlement(t, f, firstKey, false, true)

	thirdClaim := prepareFriendSettlement(t, f, "9", 3)
	third := addressedFriendRequest(thirdClaim, after)
	reserveTestFriendRequest(t, f.db, f.scope, after, thirdClaim.FriendCode, limits, third, ErrFriendRequestQueueFull)
	expectFriendRequestCharges(t, f.db, 2, 2, int64(len(first.Ciphertext)+len(second.Ciphertext)))
}
