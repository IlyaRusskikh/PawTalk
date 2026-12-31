package relaypolicy

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFriendDecisionSuccessorClaimConsumesOneTimePublication(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return InstallFriendDecisionSuccessorPreKeySchema(t.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
	firstPair := f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 10, f.now.Add(time.Minute))
	f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 11, f.now.Add(time.Minute))
	claim := SuccessorPreKeyClaim{
		RequesterID: f.claim.RequesterID, RequestID: f.claim.RequestID,
		RequestDigest: strings.Repeat("a", 64), Epoch: 2, DecisionHeadDigest: strings.Repeat("b", 64),
		SuccessorID: f.claim.RecipientID, SuccessorDeviceID: f.claim.RecipientDeviceID,
		RequesterDeviceID: f.claim.RequesterDeviceID, RequesterGrantID: f.claim.RequesterGrantID,
		SuccessorGrantID: f.issue.IssuerGrantID, RequesterRosterHead: strings.Repeat("c", 64),
		SuccessorRosterHead: f.claim.RecipientRosterHead, OperationID: strings.Repeat("d", 64),
		ExpiresAtMS: f.now.Add(2 * time.Minute).UnixMilli(),
	}
	claimAt := func(input SuccessorPreKeyClaim) (ClaimedSignalPreKey, error) {
		var result ClaimedSignalPreKey
		err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			var err error
			result, err = ClaimFriendDecisionSuccessorPreKey(t.Context(), tx, f.scope, f.now, input, nil)
			return err
		})
		return result, err
	}
	first, err := claimAt(claim)
	if err != nil || !first.Inserted || first.Publication != firstPair {
		t.Fatalf("first successor claim: %+v, %v", first, err)
	}
	retry, err := claimAt(claim)
	if err != nil || retry.Inserted || retry.Publication != firstPair {
		t.Fatalf("exact retry changed pair: %+v, %v", retry, err)
	}
	changed := claim
	changed.OperationID = strings.Repeat("e", 64)
	if _, err := claimAt(changed); !errors.Is(err, ErrFriendDecisionSuccessorClaimDenied) {
		t.Fatalf("different ACK reused claim: %v", err)
	}
	changed = claim
	changed.SuccessorRosterHead = strings.Repeat("e", 64)
	if _, err := claimAt(changed); !errors.Is(err, ErrFriendDecisionSuccessorClaimDenied) {
		t.Fatalf("changed successor roster reused claim: %v", err)
	}
	changed = claim
	changed.RequestID = strings.Repeat("f", 64)
	second, err := claimAt(changed)
	if err != nil || !second.Inserted || second.Publication.ECPreKeyID == firstPair.ECPreKeyID {
		t.Fatalf("one-time publication reused: %+v, %v", second, err)
	}
	if ordinary, err := f.claimAt(t, f.now, f.claim); err != nil || ordinary.Publication.Proof != "" {
		t.Fatalf("ordinary claim saw successor-reserved publication: %+v, %v", ordinary, err)
	}
}
