package relaypolicy

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestRelayGrantExpiryCapsOnlyExactDelegatedBranch(t *testing.T) {
	db := newGrantTestDB(t)
	now := grantTime()
	original, reduced := now.Add(time.Hour), now.Add(30*time.Minute)
	capacity := Capacity{TotalProfiles: 12}
	for _, request := range []GrantRequest{
		{ID: "root", ProfileID: "first", Source: OperatorGrant, ExpiresAt: original, DelegationDepth: 2},
		{ID: "child", ProfileID: "second", Source: DelegatedGrant, ExpiresAt: original, ParentID: "root", IssuerProfileID: "first", DelegationDepth: 1},
		{ID: "grandchild", ProfileID: "third", Source: DelegatedGrant, ExpiresAt: original, ParentID: "child", IssuerProfileID: "second"},
		{ID: "invalid-grandchild", ProfileID: "fourth", Source: DelegatedGrant, ExpiresAt: original, ParentID: "child", IssuerProfileID: "second"},
		{ID: "independent", ProfileID: "second", Source: OperatorGrant, ExpiresAt: original},
	} {
		issueTestGrant(t, db, now, capacity, request, nil)
	}

	ctx := t.Context()
	if _, err := db.ExecContext(ctx, "UPDATE relay_admission_grants SET expires_at_ms=? WHERE grant_id=?",
		original.Add(time.Minute).UnixMilli(), "invalid-grandchild"); err != nil {
		t.Fatal(err)
	}
	expectGrantTier(t, db, now, "fourth", NoAccess)
	edit := func(at time.Time, id string, expected, expiry time.Time, wantChange bool, wantErr error) {
		t.Helper()
		var changed bool
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			var err error
			changed, err = ChangeGrantExpiry(ctx, tx, at, testGrantPolicy(capacity).Grants, GrantExpiryChange{id, expected, expiry})
			return err
		})
		if !errors.Is(err, wantErr) || changed != wantChange {
			t.Fatalf("change %s = %t, %v, want %t, %v", id, changed, err, wantChange, wantErr)
		}
	}

	rollback := errors.New("Host did not finalize")
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		changed, err := ChangeGrantExpiry(ctx, tx, now, GrantLimits{}, GrantExpiryChange{"root", original, reduced})
		if err != nil || !changed {
			t.Fatalf("shorten with zero issuance budget = %t, %v", changed, err)
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("rollback: %v", err)
	}
	edit(now, "child", original, original.Add(time.Minute), false, ErrDelegationDenied)
	edit(now, "root", original, reduced, true, nil)
	expectGrantTier(t, db, now, "fourth", NoAccess)
	edit(now, "root", original, now.Add(20*time.Minute), false, ErrGrantExpiryChanged)
	edit(now, "root", reduced, now.Add(25*time.Hour), false, ErrGrantLifetime)
	edit(now, "root", reduced, reduced, false, nil)
	edit(now, "root", reduced, original, true, nil)
	expectGrantTier(t, db, now, "fourth", NoAccess)

	for _, grant := range []struct {
		id, profile string
		expiry      time.Time
	}{
		{"root", "first", original},
		{"child", "second", reduced},
		{"grandchild", "third", reduced},
		{"independent", "second", original},
	} {
		expiry, err := ActiveGrantExpiry(ctx, db, now.UnixMilli(), grant.profile, grant.id)
		if err != nil || expiry != grant.expiry.UnixMilli() {
			t.Fatalf("expiry of %s = %d, %v, want %d", grant.id, expiry, err, grant.expiry.UnixMilli())
		}
	}
	edit(reduced, "child", reduced, original, false, ErrGrantNotFound)
	expectGrantTier(t, db, reduced, "second", ExternalAccess)
	expectGrantTier(t, db, reduced, "third", NoAccess)
	revokeTestGrant(t, db, reduced, Revocation{GrantID: "independent"}, nil)
	edit(reduced, "independent", original, original.Add(time.Minute), false, ErrGrantNotFound)
}
