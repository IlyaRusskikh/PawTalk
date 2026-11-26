package relaypolicy

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type signalPreKeyClaimFixture struct {
	db    *sql.DB
	now   time.Time
	scope FriendCodeScope
	limit FriendCodeLimits
	issue FriendCodeIssue
	claim SignalPreKeyClaim
}

func newSignalPreKeyClaimFixture(t *testing.T) signalPreKeyClaimFixture {
	t.Helper()
	db, now, scope, limit, issue := newFriendCodeFixture(t)
	issue.RecipientID = strings.Repeat("1", 64)
	issue.IssuerGrantID = "prekey-recipient"
	addFriendCodeGrant(t, db, now, issue.IssuerGrantID, issue.RecipientID)
	claim := SignalPreKeyClaim{
		RequesterID: strings.Repeat("2", 64), RequesterDeviceID: strings.Repeat("3", 64), RequesterGrantID: "prekey-sender",
		RecipientID: issue.RecipientID, RecipientDeviceID: strings.Repeat("4", 64), RecipientRosterHead: strings.Repeat("5", 64),
		RequestID: strings.Repeat("6", 64),
	}
	addFriendCodeGrant(t, db, now, claim.RequesterGrantID, claim.RequesterID)
	claim.FriendCode = issueTestFriendCode(t, db, scope, now, limit, issue, nil)
	return signalPreKeyClaimFixture{db, now, scope, limit, issue, claim}
}

func (f signalPreKeyClaimFixture) publish(t *testing.T, device, roster string, id uint32, expiresAt time.Time) SignalPreKeyPublication {
	t.Helper()
	pair := SignalPreKeyPublication{
		ProfileID: f.issue.RecipientID, DeviceID: device, RosterHead: roster,
		GrantID: f.issue.IssuerGrantID, ECPreKeyID: id, PQPreKeyID: id,
		ExpiresAtMS: expiresAt.UnixMilli(), Proof: fmt.Sprintf(`{"fixturePair":%d}`, id),
	}
	err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		_, err := RecordSignalPreKey(t.Context(), tx, f.scope, f.now, pair, 20, 3)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func (f signalPreKeyClaimFixture) claimAt(t *testing.T, now time.Time, input SignalPreKeyClaim) (ClaimedSignalPreKey, error) {
	t.Helper()
	var result ClaimedSignalPreKey
	err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		var err error
		result, err = ClaimSignalPreKey(t.Context(), tx, f.scope, now, input)
		return err
	})
	return result, err
}

func TestRelaySignalPreKeyClaimBindsOneLogicalRequest(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	if got, err := f.claimAt(t, f.now, f.claim); err != nil || got != (ClaimedSignalPreKey{ExpiresAtMS: f.issue.ExpiresAt.UnixMilli()}) {
		t.Fatalf("empty pool claim = %+v, %v", got, err)
	}
	pair := f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 8, f.now.Add(time.Minute))
	first, err := f.claimAt(t, f.now, f.claim)
	if err != nil || first != (ClaimedSignalPreKey{Publication: pair, ExpiresAtMS: pair.ExpiresAtMS, Inserted: true}) {
		t.Fatalf("first claim = %+v, %v", first, err)
	}
	f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 9, f.now.Add(10*time.Minute))
	retry, err := f.claimAt(t, f.now, f.claim)
	first.Inserted = false
	if err != nil || retry != first {
		t.Fatalf("claim retry = %+v, %v, want original %+v", retry, err, first)
	}
	addFriendCodeGrant(t, f.db, f.now, "another-sender-grant", f.claim.RequesterID)
	addFriendCodeGrant(t, f.db, f.now, "different-sender-grant", strings.Repeat("e", 64))
	otherIssue := f.issue
	otherIssue.CodeID = "code-2"
	otherCode := issueTestFriendCode(t, f.db, f.scope, f.now, f.limit, otherIssue, nil)
	for _, tc := range []struct {
		name   string
		change func(*SignalPreKeyClaim)
	}{
		{"different request", func(input *SignalPreKeyClaim) { input.RequestID = strings.Repeat("7", 64) }},
		{"different device", func(input *SignalPreKeyClaim) { input.RequesterDeviceID = strings.Repeat("8", 64) }},
		{"different live grant", func(input *SignalPreKeyClaim) { input.RequesterGrantID = "another-sender-grant" }},
		{"different sender", func(input *SignalPreKeyClaim) {
			input.RequesterID, input.RequesterGrantID = strings.Repeat("e", 64), "different-sender-grant"
		}},
		{"same logical request with another code", func(input *SignalPreKeyClaim) { input.FriendCode = otherCode }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := f.claim
			tc.change(&input)
			if got, err := f.claimAt(t, f.now, input); !errors.Is(err, ErrSignalPreKeyDenied) || got != (ClaimedSignalPreKey{}) {
				t.Fatalf("conflicting claim = %+v, %v; want denial", got, err)
			}
		})
	}
	siblingDevice := f.claim
	siblingDevice.RecipientDeviceID = strings.Repeat("a", 64)
	siblingPair := f.publish(t, siblingDevice.RecipientDeviceID, f.claim.RecipientRosterHead, 10, f.now.Add(time.Minute))
	if got, err := f.claimAt(t, f.now, siblingDevice); err != nil || !got.Inserted || got.Publication != siblingPair {
		t.Fatalf("sibling device claim = %+v, %v", got, err)
	}
	updatedRoster := f.claim
	updatedRoster.RecipientRosterHead = strings.Repeat("b", 64)
	f.publish(t, f.claim.RecipientDeviceID, updatedRoster.RecipientRosterHead, 11, f.now.Add(10*time.Minute))
	if got, err := f.claimAt(t, f.now, updatedRoster); err != nil || got != (ClaimedSignalPreKey{ExpiresAtMS: f.issue.ExpiresAt.UnixMilli()}) {
		t.Fatalf("changed roster reassigned a claim = %+v, %v", got, err)
	}
	if got, err := f.claimAt(t, f.now.Add(time.Minute), f.claim); err != nil || got != (ClaimedSignalPreKey{ExpiresAtMS: f.issue.ExpiresAt.UnixMilli()}) {
		t.Fatalf("stale retry reassigned a claim = %+v, %v", got, err)
	}
	var claims, uses int
	err = f.db.QueryRowContext(t.Context(), `SELECT
		(SELECT COUNT(*) FROM relay_signal_prekey_claims), (SELECT COUNT(*) FROM relay_friend_code_uses)`).Scan(&claims, &uses)
	if err != nil || claims != 2 || uses != 0 {
		t.Fatalf("claims = %d, uses = %d, query error %v", claims, uses, err)
	}
}

func TestRelaySignalPreKeyClaimSerializesCompetingCodes(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	pair := f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 1, f.now.Add(10*time.Minute))
	second := f.claim
	second.RequesterID, second.RequesterGrantID = strings.Repeat("e", 64), "second-sender"
	addFriendCodeGrant(t, f.db, f.now, second.RequesterGrantID, second.RequesterID)
	otherIssue := f.issue
	otherIssue.CodeID = "code-2"
	second.FriendCode = issueTestFriendCode(t, f.db, f.scope, f.now, f.limit, otherIssue, nil)
	start := make(chan struct{})
	type outcome struct {
		result ClaimedSignalPreKey
		err    error
	}
	outcomes := make(chan outcome, 2)
	for _, input := range []SignalPreKeyClaim{f.claim, second} {
		go func() {
			<-start
			result, err := f.claimAt(t, f.now, input)
			outcomes <- outcome{result, err}
		}()
	}
	close(start)
	var inserted int
	for range 2 {
		out := <-outcomes
		if out.err != nil {
			t.Fatal(out.err)
		}
		if out.result.Inserted && out.result.Publication == pair {
			inserted++
		} else if out.result != (ClaimedSignalPreKey{ExpiresAtMS: f.issue.ExpiresAt.UnixMilli()}) {
			t.Fatalf("competing code got unexpected result %+v", out.result)
		}
	}
	if inserted != 1 {
		t.Fatalf("one publication was reserved %d times", inserted)
	}
}

func TestRelaySignalPreKeyClaimCapsRetainedDevicesAndObservesCodeUse(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	for i := range maxSignalPreKeyClaimsPerCode + 1 {
		input := f.claim
		raw := sha256.Sum256([]byte(fmt.Sprintf("fixture-device-%d", i)))
		input.RecipientDeviceID = hex.EncodeToString(raw[:])
		pair := f.publish(t, input.RecipientDeviceID, input.RecipientRosterHead, 1, f.now.Add(time.Minute))
		if i == maxSignalPreKeyClaimsPerCode {
			if got, err := f.claimAt(t, f.now, input); err != nil || got != (ClaimedSignalPreKey{ExpiresAtMS: f.issue.ExpiresAt.UnixMilli()}) {
				t.Fatalf("claim beyond cap = %+v, %v", got, err)
			}
			break
		}
		if got, err := f.claimAt(t, f.now, input); err != nil || !got.Inserted || got.Publication != pair {
			t.Fatalf("claim %d = %+v, %v", i, got, err)
		}
	}
	raw := sha256.Sum256([]byte("fixture-device-0"))
	input := f.claim
	input.RecipientDeviceID = hex.EncodeToString(raw[:])
	if got, err := f.claimAt(t, f.now, input); err != nil || got.Inserted || got.Publication.DeviceID != input.RecipientDeviceID {
		t.Fatalf("original retry at cap = %+v, %v", got, err)
	}
	_, err := f.db.ExecContext(t.Context(), `
		INSERT INTO relay_friend_code_uses
		    (relay_id,generation_id,code_id,requester_id,request_id,ciphertext_digest,expires_at_ms)
		VALUES (?,?,?,?,?,zeroblob(32),?)`,
		f.scope.RelayID, f.scope.GenerationID, f.issue.CodeID, f.claim.RequesterID, f.claim.RequestID, f.issue.ExpiresAt.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.claimAt(t, f.now, input); !errors.Is(err, ErrSignalPreKeyDenied) || got != (ClaimedSignalPreKey{}) {
		t.Fatalf("consumed code claim = %+v, %v; want denial", got, err)
	}
}

func TestRelaySignalPreKeyClaimBindsRequestAdmission(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 8, f.now.Add(time.Minute))
	claim, err := f.claimAt(t, f.now, f.claim)
	if err != nil || !claim.Inserted {
		t.Fatalf("reserve pair: inserted=%t, err=%v", claim.Inserted, err)
	}
	use := FriendCodeUse{
		RequesterID: f.claim.RequesterID, RequesterDeviceID: f.claim.RequesterDeviceID,
		RequesterGrantID: f.claim.RequesterGrantID, RecipientID: f.claim.RecipientID,
		RecipientRosterHead: f.claim.RecipientRosterHead, RequestID: f.claim.RequestID,
		QueueExpiresAt: f.now.Add(10 * time.Minute), CiphertextDigest: sha256.Sum256([]byte("fixture only")),
	}
	other := f.issue
	other.CodeID = "alternate-code"
	otherBearer := issueTestFriendCode(t, f.db, f.scope, f.now, f.limit, other, nil)
	admitTestFriendCode(t, f.db, f.scope, f.now, otherBearer, use, ErrFriendCodeUnavailable)
	wrongDevice := use
	wrongDevice.RequesterDeviceID = strings.Repeat("f", 64)
	admitTestFriendCode(t, f.db, f.scope, f.now, f.claim.FriendCode, wrongDevice, ErrFriendCodeUnavailable)
	wrongHead := use
	wrongHead.RecipientRosterHead = strings.Repeat("e", 64)
	admitTestFriendCode(t, f.db, f.scope, f.now, f.claim.FriendCode, wrongHead, ErrFriendCodeUnavailable)
	admitTestFriendCode(t, f.db, f.scope, f.now.Add(time.Minute), f.claim.FriendCode, use, ErrFriendCodeUnavailable)
	if got := admitTestFriendCode(t, f.db, f.scope, f.now, f.claim.FriendCode, use, nil); got.Duplicate {
		t.Fatal("first admission under the claimed pair was treated as a retry")
	}
	if got := admitTestFriendCode(t, f.db, f.scope, f.now.Add(time.Minute), f.claim.FriendCode, use, nil); !got.Duplicate {
		t.Fatal("exact accepted retry failed after prekey expiry")
	}
}
