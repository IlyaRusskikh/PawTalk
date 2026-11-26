package relaypolicy

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestCommunityRelayBindingRequiresExplicitEndBeforeChange(t *testing.T) {
	db := newGrantTestDB(t)
	ctx, now := t.Context(), grantTime()
	policy := testGrantPolicy(Capacity{TotalProfiles: 4, ReservedMembers: 2})
	const communityProfile = "community-profile"
	first := GrantRequest{ID: "member-first", ProfileID: "friends-first", Source: MembershipGrant,
		MembershipIncarnation: "incarnation-first", ExpiresAt: now.Add(time.Minute)}
	replacement := GrantRequest{ID: "member-replacement", ProfileID: "friends-other", Source: MembershipGrant,
		MembershipIncarnation: "incarnation-other", ExpiresAt: now.Add(time.Hour)}
	issue := func(at time.Time, request GrantRequest) error {
		return grantTxn(ctx, db, func(tx *sql.Tx) error {
			return IssueCommunityGrant(ctx, tx, at, policy, 2, communityProfile, request)
		})
	}
	if err := issue(now, first); err != nil {
		t.Fatal(err)
	}
	if err := issue(now, replacement); !errors.Is(err, ErrCommunityProfileBound) {
		t.Fatalf("different profile while bound = %v", err)
	}

	renewal := first
	renewal.ID = "member-renewal"
	if err := issue(now, renewal); err != nil {
		t.Fatalf("renewal for same profile = %v", err)
	}
	afterExpiry := first.ExpiresAt
	expectGrantTier(t, db, afterExpiry, first.ProfileID, NoAccess)
	expectGrantOccupancy(t, db, afterExpiry, Occupancy{})
	if err := issue(afterExpiry, replacement); !errors.Is(err, ErrCommunityProfileBound) {
		t.Fatalf("different profile after grant expiry = %v", err)
	}
	issueTestGrant(t, db, afterExpiry, policy.Capacity, GrantRequest{ID: "operator-first", ProfileID: first.ProfileID,
		Source: OperatorGrant, ExpiresAt: replacement.ExpiresAt}, nil)

	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return RevokeCommunityMemberships(ctx, tx, afterExpiry, 2, []string{communityProfile})
	}); err != nil {
		t.Fatal(err)
	}
	if err := issue(afterExpiry, replacement); err != nil {
		t.Fatalf("change after explicit end = %v", err)
	}
	expectGrantTier(t, db, afterExpiry, first.ProfileID, ExternalAccess)
	expectGrantTier(t, db, afterExpiry, replacement.ProfileID, MemberAccess)
	renewal.ID, renewal.ExpiresAt = "member-old-incarnation", replacement.ExpiresAt
	if err := issue(afterExpiry, renewal); !errors.Is(err, ErrMembershipEnded) {
		t.Fatalf("ended incarnation reused = %v", err)
	}
}

func TestCommunityRelayBindingSerializesDifferentFriendsProfiles(t *testing.T) {
	db := newGrantTestDB(t)
	ctx, now := t.Context(), grantTime()
	policy := testGrantPolicy(Capacity{TotalProfiles: 4, ReservedMembers: 2})
	results := make(chan error, 2)
	for _, id := range []string{"first", "other"} {
		go func() {
			results <- grantTxn(ctx, db, func(tx *sql.Tx) error {
				return IssueCommunityGrant(ctx, tx, now, policy, 2, "same-community-profile",
					GrantRequest{ID: id, ProfileID: id, MembershipIncarnation: id,
						Source: MembershipGrant, ExpiresAt: now.Add(time.Hour)})
			})
		}()
	}
	var issued, refused int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			issued++
		case errors.Is(err, ErrCommunityProfileBound):
			refused++
		default:
			t.Fatalf("concurrent binding: %v", err)
		}
	}
	if issued != 1 || refused != 1 {
		t.Fatalf("issued %d, refused %d", issued, refused)
	}
	expectGrantOccupancy(t, db, now, Occupancy{ActiveProfiles: 1})
	var rows int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM relay_community_memberships").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("enrollment rows = %d, %v", rows, err)
	}
}

// An older database can contain conflicting bindings created before DEC-11.
// Neither membership path is valid until the conflict is explicitly ended.
func TestCommunityRelayBindingDeniesLegacyConflictsOnRead(t *testing.T) {
	db := newGrantTestDB(t)
	ctx, now := t.Context(), grantTime()
	policy := testGrantPolicy(Capacity{TotalProfiles: 4, ReservedMembers: 2})
	first := GrantRequest{ID: "first-member", ProfileID: "first-friends", MembershipIncarnation: "first-incarnation",
		Source: MembershipGrant, ExpiresAt: now.Add(time.Hour)}
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return IssueCommunityGrant(ctx, tx, now, policy, 2, "community", first)
	}); err != nil {
		t.Fatal(err)
	}
	issueTestGrant(t, db, now, policy.Capacity, GrantRequest{ID: "operator-first", ProfileID: first.ProfileID,
		Source: OperatorGrant, ExpiresAt: first.ExpiresAt}, nil)
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO relay_community_memberships
		  (incarnation, community_api, community_profile_id, relay_profile_id)
		  VALUES ('other-incarnation', 2, 'community', 'other-friends')`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO relay_admission_grants
		  (grant_id,profile_id,source,membership_incarnation,issued_at_ms,expires_at_ms,delegation_depth)
		  VALUES ('other-member','other-friends',2,'other-incarnation',?,?,0)`, now.UnixMilli(), first.ExpiresAt.UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expectGrantTier(t, db, now, first.ProfileID, ExternalAccess)
	expectGrantTier(t, db, now, "other-friends", NoAccess)
	expectGrantOccupancy(t, db, now, Occupancy{ActiveProfiles: 1, ExternalProfiles: 1})
}
