package relaypolicy

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelayConsentAndFriendSignalPreKeyClaimsShareOnlyOneOrdinaryPool(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	input := ConsentSignalPreKeyClaim{ConsentDigest: strings.Repeat("8", 64), AttemptID: strings.Repeat("9", 64),
		RequesterID: f.claim.RequesterID, RequesterDeviceID: f.claim.RequesterDeviceID,
		RequesterGrantID: f.claim.RequesterGrantID, RequesterRosterHead: strings.Repeat("a", 64),
		RecipientID: f.claim.RecipientID, RecipientDeviceID: f.claim.RecipientDeviceID,
		RecipientGrantID: f.issue.IssuerGrantID, RecipientRosterHead: f.claim.RecipientRosterHead,
		ConsentExpiresAtMS: f.now.Add(5 * time.Minute).UnixMilli()}
	take := func(at time.Time, request ConsentSignalPreKeyClaim) (ClaimedSignalPreKey, error) {
		t.Helper()
		var result ClaimedSignalPreKey
		err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			var err error
			result, err = ClaimConsentSignalPreKey(t.Context(), tx, f.scope, at, request)
			return err
		})
		return result, err
	}
	empty := func(result ClaimedSignalPreKey, err error) {
		t.Helper()
		if err != nil || result.Inserted || result.AllocationExpired || result.Publication != (SignalPreKeyPublication{}) || result.ExpiresAtMS <= f.now.UnixMilli() {
			t.Fatalf("empty pool produced a claim: %+v, %v", result, err)
		}
	}
	result, err := take(f.now, input)
	empty(result, err)
	first := f.publish(t, input.RecipientDeviceID, input.RecipientRosterHead, 1, f.now.Add(time.Minute))
	result, err = take(f.now, input)
	if err != nil || !result.Inserted || result.Publication != first {
		t.Fatalf("first consent claim = %+v, %v", result, err)
	}
	result, err = f.claimAt(t, f.now, f.claim)
	empty(result, err)
	second := f.publish(t, input.RecipientDeviceID, input.RecipientRosterHead, 2, f.now.Add(2*time.Minute))
	result, err = f.claimAt(t, f.now, f.claim)
	if err != nil || !result.Inserted || result.Publication != second {
		t.Fatalf("friend claim reused a pair committed by consent: %+v, %v", result, err)
	}
	other := input
	other.ConsentDigest, other.AttemptID = strings.Repeat("b", 64), strings.Repeat("c", 64)
	result, err = take(f.now, other)
	empty(result, err)
	third := f.publish(t, input.RecipientDeviceID, input.RecipientRosterHead, 3, f.now.Add(3*time.Minute))
	result, err = take(f.now, other)
	if err != nil || !result.Inserted || result.Publication != third {
		t.Fatalf("fresh consent reused a pair committed by friendship: %+v, %v", result, err)
	}
	result, err = take(f.now, input)
	if err != nil || result.Inserted || result.Publication != first || result.ExpiresAtMS != first.ExpiresAtMS {
		t.Fatalf("exact retry changed its published pair: %+v, %v", result, err)
	}
	for _, change := range []func(*ConsentSignalPreKeyClaim){
		func(claim *ConsentSignalPreKeyClaim) { claim.AttemptID = strings.Repeat("d", 64) },
		func(claim *ConsentSignalPreKeyClaim) { claim.ConsentDigest = strings.Repeat("e", 64) },
		func(claim *ConsentSignalPreKeyClaim) { claim.RequesterDeviceID = strings.Repeat("f", 64) },
		func(claim *ConsentSignalPreKeyClaim) { claim.RecipientRosterHead = strings.Repeat("a", 64) },
	} {
		conflict := input
		change(&conflict)
		if result, err := take(f.now, conflict); result != (ClaimedSignalPreKey{}) || !errors.Is(err, ErrSignalPreKeyDenied) {
			t.Fatalf("conflicting operation returned a claim: %+v, %v", result, err)
		}
	}
	own := other
	own.ConsentDigest, own.AttemptID = strings.Repeat("4", 64), strings.Repeat("5", 64)
	own.RequesterID, own.RequesterGrantID, own.RequesterRosterHead = own.RecipientID, own.RecipientGrantID, own.RecipientRosterHead
	takeOwn := func(at time.Time) (ClaimedSignalPreKey, error) {
		var result ClaimedSignalPreKey
		err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			var err error
			result, err = ClaimOwnDeviceSignalPreKey(t.Context(), tx, f.scope, at, own)
			return err
		})
		return result, err
	}
	result, err = takeOwn(f.now)
	empty(result, err)
	fourth := third
	fourth.ECPreKeyID, fourth.PQPreKeyID = 4, 4
	fourth.ExpiresAtMS = f.now.Add(4 * time.Minute).UnixMilli()
	fourth.Proof = `{"fixturePair":4}`
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		_, err := RecordSignalPreKey(t.Context(), tx, f.scope, f.now, fourth, 20, 4)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	result, err = takeOwn(f.now)
	if err != nil || !result.Inserted || result.Publication != fourth {
		t.Fatalf("own-device claim reused a previously allocated ordinary pair: %+v, %v", result, err)
	}
	freshConsent := other
	freshConsent.ConsentDigest, freshConsent.AttemptID = strings.Repeat("5", 64), strings.Repeat("6", 64)
	result, err = take(f.now, freshConsent)
	empty(result, err)
	result, err = take(f.now.Add(time.Minute), input)
	if err != nil || result.Inserted || !result.AllocationExpired || result.Publication != (SignalPreKeyPublication{}) {
		t.Fatalf("exact expired claim did not remain spent: %+v, %v", result, err)
	}
}

func TestExpiredConsentPreKeyDoesNotConsumeReplacementFromOrdinaryPool(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	expires := f.now.Add(time.Minute)
	expiredPair := f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 1, expires)
	freshPair := f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 2, expires.Add(time.Minute))
	claim := ConsentSignalPreKeyClaim{
		ConsentDigest: strings.Repeat("8", 64), AttemptID: strings.Repeat("9", 64),
		RequesterID: f.claim.RequesterID, RequesterDeviceID: f.claim.RequesterDeviceID,
		RequesterGrantID: f.claim.RequesterGrantID, RequesterRosterHead: strings.Repeat("a", 64),
		RecipientID: f.claim.RecipientID, RecipientDeviceID: f.claim.RecipientDeviceID,
		RecipientGrantID: f.issue.IssuerGrantID, RecipientRosterHead: f.claim.RecipientRosterHead,
		ConsentExpiresAtMS: f.now.Add(5 * time.Minute).UnixMilli(),
	}
	take := func(at time.Time, input ConsentSignalPreKeyClaim) (ClaimedSignalPreKey, error) {
		t.Helper()
		var result ClaimedSignalPreKey
		err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			var err error
			result, err = ClaimConsentSignalPreKey(t.Context(), tx, f.scope, at, input)
			return err
		})
		return result, err
	}
	result, err := take(f.now, claim)
	if err != nil || !result.Inserted || result.AllocationExpired || result.Publication != expiredPair {
		t.Fatalf("initial claim = %+v, %v", result, err)
	}
	result, err = take(expires, claim)
	if err != nil || result.Inserted || !result.AllocationExpired || result.Publication != (SignalPreKeyPublication{}) ||
		result.ExpiresAtMS <= expires.UnixMilli() {
		t.Fatalf("retry at expiry disclosed or consumed a key: %+v, %v", result, err)
	}
	changedAttempt := claim
	changedAttempt.AttemptID = strings.Repeat("c", 64)
	if result, err := take(expires, changedAttempt); result != (ClaimedSignalPreKey{}) || !errors.Is(err, ErrSignalPreKeyDenied) {
		t.Fatalf("another attempt on the same consent was not denied: %+v, %v", result, err)
	}
	changedAttempt.ConsentDigest = strings.Repeat("d", 64)
	result, err = take(expires, changedAttempt)
	if err != nil || !result.Inserted || result.Publication != freshPair {
		t.Fatalf("fresh consent did not claim the unused ordinary key: %+v, %v", result, err)
	}
}

func TestRelayFriendPreKeyClaimReadsLegacyVolumeWithoutConsentClaims(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	if _, err := f.db.ExecContext(t.Context(), "DROP TABLE main.relay_consent_signal_prekey_claims; DROP TABLE main.relay_own_device_signal_prekey_claims"); err != nil {
		t.Fatal(err)
	}
	pair := f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 1, f.now.Add(time.Minute))
	if result, err := f.claimAt(t, f.now, f.claim); err != nil || !result.Inserted || result.Publication != pair {
		t.Fatalf("legacy friend claim = %+v, %v", result, err)
	}
}
