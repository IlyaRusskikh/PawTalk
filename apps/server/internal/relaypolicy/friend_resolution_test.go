package relaypolicy

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestRelayFriendResolutionSharesQueueAndRetainsExactResponseAfterCleanup(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	clock := func() time.Time { return f.now }
	limits := publicationTestQueue()
	limits.MaxRetainedReservations = 2
	claim := prepareFriendSettlement(t, f, "", 1)
	request := addressedFriendRequest(claim, f.now)
	reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, limits, request, nil)
	key := FriendRequestInboxKey{RequesterID: request.RequesterID, RequestID: request.RequestID}
	response := []byte("opaque synthetic reverse response")
	readRoute := func() (FriendResolutionRoute, error) {
		var route FriendResolutionRoute
		err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
			var err error
			route, err = ReadFriendResolutionRoute(ctx, tx, f.scope, f.now, key)
			return err
		})
		return route, err
	}
	reserve := func(expires time.Time, ciphertext []byte, wantDuplicate bool, wantErr error) FriendResolutionRecord {
		t.Helper()
		var record FriendResolutionRecord
		var duplicate bool
		err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
			var err error
			record, duplicate, err = ReserveFriendResolution(ctx, tx, f.scope, f.now, key, limits, expires, ciphertext)
			return err
		})
		if duplicate != wantDuplicate || !errors.Is(err, wantErr) {
			t.Fatalf("reserve resolution: duplicate=%t, err=%v; want %t, %v", duplicate, err, wantDuplicate, wantErr)
		}
		return record
	}
	if _, err := readRoute(); !errors.Is(err, ErrFriendResolutionUnavailable) {
		t.Fatalf("unpublished original allowed a reply route: %v", err)
	}
	broker := &deviceCleanupBroker{unsettled: make(map[string]bool)}
	if _, err := PublishReservedFriendRequest(ctx, f.db, broker, f.scope, clock, request); err != nil {
		t.Fatal(err)
	}
	if _, err := readRoute(); !errors.Is(err, ErrFriendResolutionUnavailable) {
		t.Fatalf("unacknowledged original allowed a reply route: %v", err)
	}
	expires := acknowledgeSettlement(t, f, FriendRequestDeliveryTarget{RequesterID: key.RequesterID, RequestID: key.RequestID,
		RecipientID: request.RecipientID, RecipientDeviceID: request.RecipientDeviceID, RequireAddress: true},
		f.issue.IssuerGrantID, sha256.Sum256(request.Ciphertext), nil)
	reserve(expires, response, false, ErrFriendRequestQueueFull)
	originalLimits := limits
	limits.MaxReservations = 2
	limits.MaxReservedBytes = int64(len(request.Ciphertext) + len(response) - 1)
	reserve(expires, response, false, ErrFriendRequestQueueFull)
	limits = originalLimits
	if changed, err := ReconcileFriendRequest(ctx, f.db, broker, f.scope, f.now, key); err != nil || !changed {
		t.Fatalf("cleanup original = %t, %v", changed, err)
	}
	if route, err := readRoute(); err != nil || route.RequesterID != request.RequesterID || route.RequesterDeviceID != request.RequesterDeviceID ||
		route.RequesterGrantID != request.RequesterGrantID || route.ResponderID != request.RecipientID ||
		route.ResponderDeviceID != request.RecipientDeviceID || route.ResponderGrantID != f.issue.IssuerGrantID || !route.ExpiresAt.Equal(expires) {
		t.Fatalf("retained reverse route = %+v, %v", route, err)
	}
	reserve(expires.Add(time.Millisecond), response, false, ErrFriendResolutionUnavailable)
	record := reserve(expires, response, false, nil)
	if duplicate := reserve(expires, response, true, nil); duplicate != record {
		t.Fatalf("immutable retry changed record: %+v", duplicate)
	}
	reserve(expires.Add(-time.Millisecond), response, false, ErrFriendRequestConflict)
	changed := append([]byte(nil), response...)
	changed[0] ^= 1
	reserve(expires, changed, false, ErrFriendRequestConflict)
	var sweep FriendResolutionCleanupSweep
	err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		keys, err := sweep.candidates(ctx, tx, f.scope, f.now, 1)
		if err != nil || len(keys) != 0 {
			t.Fatalf("live resolution selected for cleanup = %+v, %v", keys, err)
		}
		keys, err = sweep.candidates(ctx, tx, f.scope, expires, 1)
		if err != nil || len(keys) != 1 || keys[0] != key {
			t.Fatalf("expired resolution omitted from cleanup = %+v, %v", keys, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	secondClaim := prepareFriendSettlement(t, f, "8", 2)
	second := addressedFriendRequest(secondClaim, f.now)
	reserveTestFriendRequest(t, f.db, f.scope, f.now, secondClaim.FriendCode, limits, second, ErrFriendRequestQueueFull)

	err = grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		if _, err := AcknowledgeFriendResolution(ctx, tx, f.scope, f.now, key, record.Digest); !errors.Is(err, ErrFriendResolutionUnavailable) {
			t.Fatalf("unpublished resolution ACK = %v", err)
		}
		stale := record
		stale.Digest[0] ^= 1
		if err := RecordFriendResolutionPublication(ctx, tx, f.scope, key, stale, 43); !errors.Is(err, ErrFriendRequestJournal) {
			t.Fatalf("stale publication = %v", err)
		}
		return RecordFriendResolutionPublication(ctx, tx, f.scope, key, record, 43)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		if _, err := AcknowledgeFriendResolution(ctx, tx, f.scope, f.now, key, sha256.Sum256(changed)); !errors.Is(err, ErrFriendResolutionUnavailable) {
			t.Fatalf("mismatched ACK = %v", err)
		}
		for range 2 {
			if deadline, err := AcknowledgeFriendResolution(ctx, tx, f.scope, f.now, key, record.Digest); err != nil || !deadline.Equal(expires) {
				t.Fatalf("exact ACK = %v, %v", deadline, err)
			}
		}
		keys, err := sweep.candidates(ctx, tx, f.scope, f.now, 1)
		if err != nil || len(keys) != 1 || keys[0] != key {
			t.Fatalf("eligible cleanup = %+v, %v", keys, err)
		}
		if err := ReleaseFriendResolution(ctx, tx, f.scope, key, record); !errors.Is(err, ErrFriendRequestJournal) {
			t.Fatalf("stale release = %v", err)
		}
		current, err := ReadFriendResolutionRecord(ctx, tx, f.scope, key)
		if err != nil {
			return err
		}
		return ReleaseFriendResolution(ctx, tx, f.scope, key, current)
	})
	if err != nil {
		t.Fatal(err)
	}
	if duplicate := reserve(expires, response, true, nil); !duplicate.Acknowledged || !duplicate.Released || duplicate.Sequence != 43 {
		t.Fatalf("settled exact retry = %+v", duplicate)
	}
	reserveTestFriendRequest(t, f.db, f.scope, f.now, secondClaim.FriendCode, limits, second, nil)
}

func TestRelayFriendResolutionRequiresBothOriginalGrantLineages(t *testing.T) {
	for _, party := range []string{"requester", "responder"} {
		t.Run(party, func(t *testing.T) {
			f := newSignalPreKeyClaimFixture(t)
			ctx := t.Context()
			claim := prepareFriendSettlement(t, f, "", 1)
			request := addressedFriendRequest(claim, f.now)
			reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, publicationTestQueue(), request, nil)
			if _, err := PublishReservedFriendRequest(ctx, f.db, &publicationTestBroker{}, f.scope, func() time.Time { return f.now }, request); err != nil {
				t.Fatal(err)
			}
			key := FriendRequestInboxKey{RequesterID: request.RequesterID, RequestID: request.RequestID}
			expires := acknowledgeSettlement(t, f, FriendRequestDeliveryTarget{RequesterID: key.RequesterID, RequestID: key.RequestID,
				RecipientID: request.RecipientID, RecipientDeviceID: request.RecipientDeviceID, RequireAddress: true},
				f.issue.IssuerGrantID, sha256.Sum256(request.Ciphertext), nil)
			grant := request.RequesterGrantID
			if party == "responder" {
				grant = f.issue.IssuerGrantID
			}
			err := grantTxn(ctx, f.db, func(tx *sql.Tx) error { return Revoke(ctx, tx, f.now, Revocation{GrantID: grant}) })
			if err != nil {
				t.Fatal(err)
			}
			err = grantTxn(ctx, f.db, func(tx *sql.Tx) error {
				if _, err := ReadFriendResolutionRoute(ctx, tx, f.scope, f.now, key); err == nil {
					t.Fatalf("revoked %s retained reply route", party)
				}
				_, _, err := ReserveFriendResolution(ctx, tx, f.scope, f.now, key, publicationTestQueue(), expires, []byte("response"))
				return err
			})
			if err == nil || errors.Is(err, ErrFriendRequestQueueFull) {
				t.Fatalf("revoked %s did not fail authorization: %v", party, err)
			}
		})
	}
}

func TestRelayFriendResolutionCleanupRequiresProvisionedLedger(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	if _, err := f.db.ExecContext(ctx, `DROP TABLE main.relay_friend_resolutions`); err != nil {
		t.Fatal(err)
	}
	var sweep FriendResolutionCleanupSweep
	err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		_, err := sweep.candidates(ctx, tx, f.scope, f.now, 1)
		return err
	})
	if !errors.Is(err, ErrFriendRequestJournal) {
		t.Fatalf("missing opted-in cleanup ledger: %v", err)
	}
	// Forward-only legacy operation remains available without a reverse table.
	claim := prepareFriendSettlement(t, f, "", 1)
	reserveTestFriendRequest(t, f.db, f.scope, f.now, claim.FriendCode, publicationTestQueue(), addressedFriendRequest(claim, f.now), nil)
}
