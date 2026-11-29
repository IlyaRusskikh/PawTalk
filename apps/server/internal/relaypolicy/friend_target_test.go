package relaypolicy

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestReadFriendTargetIsReadOnlyAndBindsConsumedUse(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	discovery := f.claim
	discovery.RecipientDeviceID = ""
	lookup := func(at time.Time, claim SignalPreKeyClaim, want FriendTargetWindow, denied bool) {
		t.Helper()
		err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
			target, err := ReadFriendTarget(ctx, tx, f.scope, at, claim)
			if target != want {
				t.Fatalf("lookup authority = %+v, want %+v", target, want)
			}
			return err
		})
		if (err != nil) != denied {
			t.Fatalf("lookup error = %v, denied=%t", err, denied)
		}
	}
	unused := FriendTargetWindow{IssuedNotBeforeMS: f.now.UnixMilli(), ExpiresAtMS: f.issue.ExpiresAt.UnixMilli()}
	lookup(f.now, discovery, unused, false)
	lookup(f.now, f.claim, unused, false)
	expired := f.issue.ExpiresAt
	lookup(expired, discovery, FriendTargetWindow{}, true)
	var claims int
	if err := f.db.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_signal_prekey_claims`).Scan(&claims); err != nil || claims != 0 {
		t.Fatalf("target lookup allocated %d prekeys: %v", claims, err)
	}
	expectFriendRequestCharges(t, f.db, 0, 0, 0)

	f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 8, f.now.Add(10*time.Second))
	if result, err := f.claimAt(t, f.now, f.claim); err != nil || !result.Inserted {
		t.Fatalf("fixture prekey claim = %t, %v", result.Inserted, err)
	}
	foreignDevice := f.claim
	foreignDevice.RequesterDeviceID = strings.Repeat("7", 64)
	lookup(f.now, foreignDevice, FriendTargetWindow{}, true)
	lookup(f.now, discovery, unused, false)
	envelope := addressedFriendRequest(f.claim, f.now)
	accepted := reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), envelope, nil)
	consumed := FriendTargetWindow{IssuedNotBeforeMS: unused.IssuedNotBeforeMS, ExpiresAtMS: accepted.ExpiresAt.UnixMilli(),
		RecipientDeviceID: f.claim.RecipientDeviceID}
	lookup(f.now, f.claim, consumed, false)
	lookup(f.now.Add(15*time.Second), discovery, consumed, false)

	alternateGrant := f.claim
	alternateGrant.RequesterGrantID = "alternate-live-grant"
	addFriendCodeGrant(t, f.db, f.now, alternateGrant.RequesterGrantID, alternateGrant.RequesterID)
	wrongTarget := f.claim
	wrongTarget.RecipientDeviceID = strings.Repeat("7", 64)
	wrongAttempt := f.claim
	wrongAttempt.RequestID = strings.Repeat("8", 64)
	wrongHead := f.claim
	wrongHead.RecipientRosterHead = strings.Repeat("9", 64)
	for _, input := range []SignalPreKeyClaim{foreignDevice, alternateGrant, wrongTarget, wrongAttempt, wrongHead} {
		lookup(f.now, input, FriendTargetWindow{}, true)
	}
	lookup(accepted.ExpiresAt, discovery, FriendTargetWindow{}, true)
	if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		changed, err := RevokeFriendCode(ctx, tx, f.scope, f.now, f.issue.RecipientID, f.issue.IssuerGrantID, f.issue.CodeID)
		if err == nil && !changed {
			return errors.New("fixture code was not revoked")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lookup(f.now, f.claim, FriendTargetWindow{}, true)
	expectFriendRequestCharges(t, f.db, 1, 1, int64(len(envelope.Ciphertext)))
}

func TestReadFriendTargetCapsExactGrantsAndRequiresSingleUse(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	bound := f.claim
	bound.RequesterGrantID = "shorter-live-grant"
	expires := f.now.Add(time.Minute)
	issueTestGrant(t, f.db, f.now, Capacity{TotalProfiles: 8}, GrantRequest{
		ID: bound.RequesterGrantID, ProfileID: bound.RequesterID, Source: OperatorGrant, ExpiresAt: expires,
	}, nil)
	err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		fresh, err := ReadFriendTarget(ctx, tx, f.scope, f.now, bound)
		if err != nil || fresh.ExpiresAtMS != expires.UnixMilli() {
			t.Fatalf("uncapped or denied exact sender grant: %+v, %v", fresh, err)
		}
		if _, err := ReadFriendTarget(ctx, tx, f.scope, expires, bound); !errors.Is(err, ErrFriendCodeUnavailable) {
			t.Fatalf("another active grant restored the expired exact grant: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	multi := f.issue
	multi.CodeID, multi.UseLimit = "multi-use-fixture", 2
	bound.FriendCode = issueTestFriendCode(t, f.db, f.scope, f.now, f.limit, multi, nil)
	err = grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		_, err := ReadFriendTarget(ctx, tx, f.scope, f.now, bound)
		return err
	})
	if !errors.Is(err, ErrFriendCodeUnavailable) {
		t.Fatalf("multi-use code admitted target lookup: %v", err)
	}
}
