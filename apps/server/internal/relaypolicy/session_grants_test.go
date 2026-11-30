package relaypolicy

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestRelaySessionGrantSelectionPreservesIndependentLineages(t *testing.T) {
	db := newGrantTestDB(t)
	ctx := t.Context()
	now := grantTime()
	memberExpiry, operatorExpiry, delegatedExpiry := now.Add(time.Hour), now.Add(45*time.Minute), now.Add(30*time.Minute)
	capacity := Capacity{TotalProfiles: 4}
	expectUnique := func(profile string, at time.Time, id string, expiry time.Time, wantErr error) {
		t.Helper()
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			gotID, gotExpiry, err := UniqueActiveGrant(ctx, tx, at.UnixMilli(), profile)
			wantExpiry := int64(0)
			if !expiry.IsZero() {
				wantExpiry = expiry.UnixMilli()
			}
			if gotID != id || gotExpiry != wantExpiry || !errors.Is(err, wantErr) {
				t.Fatalf("implicit grant for %s = %q, %d, %v; want %q, %d, %v", profile, gotID, gotExpiry, err, id, wantExpiry, wantErr)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	expectExact := func(profile, id string, at time.Time, expiry time.Time, wantErr error) {
		t.Helper()
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			got, err := ActiveGrantExpiry(ctx, tx, at.UnixMilli(), profile, id)
			want := int64(0)
			if !expiry.IsZero() {
				want = expiry.UnixMilli()
			}
			if got != want || !errors.Is(err, wantErr) {
				t.Fatalf("explicit grant %s for %s = %d, %v; want %d, %v", id, profile, got, err, want, wantErr)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	none := time.Time{}
	expectUnique("member", now, "", none, ErrGrantNotFound)
	issueTestGrant(t, db, now, capacity, GrantRequest{ID: "member-path", ProfileID: "member", Source: MembershipGrant,
		MembershipIncarnation: "current-incarnation", ExpiresAt: memberExpiry, DelegationDepth: 1}, nil)
	expectUnique("member", now, "member-path", memberExpiry, nil)
	issueTestGrant(t, db, now, capacity, GrantRequest{ID: "operator-path", ProfileID: "member", Source: OperatorGrant,
		ExpiresAt: operatorExpiry}, nil)
	issueTestGrant(t, db, now, capacity, GrantRequest{ID: "delegated-path", ProfileID: "friend", Source: DelegatedGrant,
		ParentID: "member-path", IssuerProfileID: "member", ExpiresAt: delegatedExpiry}, nil)
	expectUnique("member", now, "", none, ErrGrantAmbiguous)
	expectUnique("friend", now, "delegated-path", delegatedExpiry, nil)
	expectExact("member", "member-path", now, memberExpiry, nil)
	expectExact("member", "operator-path", now, operatorExpiry, nil)
	expectExact("friend", "member-path", now, none, ErrGrantNotFound)
	expectExact("friend", "delegated-path", delegatedExpiry, none, ErrGrantNotFound)

	revokedAt := now.Add(time.Minute)
	revokeTestGrant(t, db, revokedAt, Revocation{MembershipIncarnation: "current-incarnation"}, nil)
	expectUnique("member", revokedAt, "operator-path", operatorExpiry, nil)
	expectExact("member", "operator-path", revokedAt, operatorExpiry, nil)
	expectExact("member", "member-path", revokedAt, none, ErrGrantNotFound)
	expectUnique("friend", revokedAt, "", none, ErrGrantNotFound)
	expectExact("friend", "delegated-path", revokedAt, none, ErrGrantNotFound)
	expectUnique("member", operatorExpiry, "", none, ErrGrantNotFound)
}
