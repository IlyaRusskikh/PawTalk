package relaypolicy

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestRelayGrantBudgetsConstrainIndependentRootsAndDelegation(t *testing.T) {
	db := newGrantTestDB(t)
	ctx, now := t.Context(), grantTime()
	policy := AdmissionPolicy{Capacity: Capacity{TotalProfiles: 10}, Grants: GrantLimits{
		ActivePerProfile: 2, ActivePerIssuer: 1, StoredRecords: 100, MaxLifetime: time.Hour,
	}}
	issue := func(at time.Time, grant GrantRequest, want error) {
		t.Helper()
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			return IssueGrant(ctx, tx, at, policy, grant)
		})
		if !errors.Is(err, want) {
			t.Fatalf("issue %s = %v; want %v", grant.ID, err, want)
		}
	}
	root := GrantRequest{ID: "operator", ProfileID: "issuer", Source: OperatorGrant,
		ExpiresAt: now.Add(time.Hour), DelegationDepth: 1}
	excessTTL := root
	excessTTL.ExpiresAt = now.Add(time.Hour + time.Second)
	issue(now, excessTTL, ErrGrantLifetime)
	issue(now, root, nil)
	first := GrantRequest{ID: "first-delegation", ProfileID: "first-friend", Source: DelegatedGrant,
		IssuerProfileID: root.ProfileID, ParentID: root.ID, ExpiresAt: now.Add(time.Minute)}
	issue(now, first, nil)
	second := first
	second.ID, second.ProfileID, second.ExpiresAt = "second-delegation", "second-friend", now.Add(time.Hour)
	issue(now, second, ErrIssuerGrantLimit)
	issue(now.Add(time.Minute), second, nil)

	alternate := GrantRequest{ID: "independent", ProfileID: second.ProfileID, Source: OperatorGrant, ExpiresAt: second.ExpiresAt}
	issue(now.Add(time.Minute), alternate, nil)
	alternate.ID = "exceeds-profile-grants"
	issue(now.Add(time.Minute), alternate, ErrProfileGrantLimit)
	expectGrantOccupancy(t, db, now.Add(time.Minute), Occupancy{ActiveProfiles: 2, ExternalProfiles: 2})
}

func TestRelayGrantMetadataBudgetCanRejectAnEnrollmentWithoutKeepingIt(t *testing.T) {
	db := newGrantTestDB(t)
	ctx, now := t.Context(), grantTime()
	policy := AdmissionPolicy{Capacity: Capacity{TotalProfiles: 4}, Grants: GrantLimits{
		ActivePerProfile: 2, ActivePerIssuer: 1, StoredRecords: 2, MaxLifetime: time.Hour,
	}}
	member := GrantRequest{ID: "member-basis", ProfileID: "friend", Source: MembershipGrant,
		MembershipIncarnation: "member-enrollment", ExpiresAt: now.Add(time.Hour)}
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return IssueCommunityGrant(ctx, tx, now, policy, 2, "member", member)
	}); err != nil {
		t.Fatal(err)
	}
	member.ID, member.ProfileID, member.MembershipIncarnation = "other-basis", "other-friend", "other-enrollment"
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		err := IssueCommunityGrant(ctx, tx, now, policy, 2, "other-member", member)
		if !errors.Is(err, ErrStoredGrantLimit) {
			t.Fatalf("enrollment budget rejection: %v", err)
		}
		// A caller may persist other results even when this admission fails.
		return nil
	}); err != nil {
		t.Fatalf("stored grant budget: %v", err)
	}
	var rows int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_community_memberships").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("rejected enrollment left metadata: %d, %v", rows, err)
	}
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return RevokeCommunityMemberships(ctx, tx, now, 2, []string{"member"})
	}); err != nil {
		t.Fatalf("budget stopped the revocation: %v", err)
	}
	expectGrantTier(t, db, now, "friend", NoAccess)
}
