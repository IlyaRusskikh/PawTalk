package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openGrantTestDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	query := url.Values{
		"_pragma": {"foreign_keys(1)", "busy_timeout(10000)"},
		"_txlock": {"immediate"},
	}
	location := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(path), "/"), RawQuery: query.Encode()}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func grantTxn(ctx context.Context, db *sql.DB, transaction func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := transaction(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func newGrantTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db := openGrantTestDB(t, filepath.Join(t.TempDir(), "membership.sqlite"))
	ctx := t.Context()
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error { return EnsureSchema(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	return db
}

func grantTime() time.Time {
	return time.Unix(1_800_000_000, 0)
}

func testGrantPolicy(capacity Capacity) AdmissionPolicy {
	return AdmissionPolicy{Capacity: capacity, Grants: GrantLimits{
		ActivePerProfile: 16, ActivePerIssuer: 32, StoredRecords: 1024, MaxLifetime: 24 * time.Hour,
	}}
}

func issueTestGrant(t *testing.T, db *sql.DB, now time.Time, capacity Capacity, request GrantRequest, want error) {
	t.Helper()
	ctx := t.Context()
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		if request.Source == MembershipGrant {
			return IssueCommunityGrant(ctx, tx, now, testGrantPolicy(capacity), 2, request.ProfileID, request)
		}
		return IssueGrant(ctx, tx, now, testGrantPolicy(capacity), request)
	})
	if !errors.Is(err, want) {
		t.Fatalf("issue %s = %v, want %v", request.ID, err, want)
	}
}

func revokeTestGrant(t *testing.T, db *sql.DB, now time.Time, request Revocation, want error) {
	t.Helper()
	ctx := t.Context()
	err := grantTxn(ctx, db, func(tx *sql.Tx) error { return Revoke(ctx, tx, now, request) })
	if !errors.Is(err, want) {
		t.Fatalf("revoke %+v = %v, want %v", request, err, want)
	}
}

func expectGrantTier(t *testing.T, db *sql.DB, now time.Time, profile string, want Tier) {
	t.Helper()
	ctx := t.Context()
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		tier, err := TierAt(ctx, tx, now, profile)
		if err == nil && tier != want {
			return fmt.Errorf("profile %s tier = %d, want %d", profile, tier, want)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func expectGrantOccupancy(t *testing.T, db *sql.DB, now time.Time, want Occupancy) {
	t.Helper()
	ctx := t.Context()
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		occupancy, err := OccupancyAt(ctx, tx, now)
		if err == nil && occupancy != want {
			return fmt.Errorf("occupancy = %+v, want %+v", occupancy, want)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRelayGrantSchemaIsAdditiveTransactionalAndReopenable(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "membership.sqlite")
	db := openGrantTestDB(t, path)
	if _, err := db.ExecContext(ctx, "PRAGMA user_version=42; CREATE TABLE community_sentinel (label TEXT); INSERT INTO community_sentinel VALUES ('preserved');"); err != nil {
		t.Fatal(err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var present int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_schema WHERE name LIKE 'relay_%'").Scan(&present); err != nil || present != 0 {
		t.Fatalf("rolled back schema count = %d, %v", present, err)
	}
	for range 2 {
		if err := grantTxn(ctx, db, func(tx *sql.Tx) error { return EnsureSchema(ctx, tx) }); err != nil {
			t.Fatal(err)
		}
	}

	now := grantTime()
	capacity := Capacity{TotalProfiles: 2}
	revokeTestGrant(t, db, now, Revocation{MembershipIncarnation: "ended-member"}, nil)
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "direct", ProfileID: "owner", Source: OperatorGrant, ExpiresAt: now.Add(time.Hour),
	}, nil)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openGrantTestDB(t, path)
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error { return EnsureSchema(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 42 {
		t.Fatalf("Community version = %d, %v", version, err)
	}
	var label string
	if err := db.QueryRowContext(ctx, "SELECT label FROM community_sentinel").Scan(&label); err != nil || label != "preserved" {
		t.Fatalf("Community data = %q, %v", label, err)
	}
	expectGrantTier(t, db, now, "owner", ExternalAccess)
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "membership-replay", ProfileID: "other", Source: MembershipGrant,
		MembershipIncarnation: "ended-member", ExpiresAt: now.Add(time.Hour),
	}, ErrMembershipEnded)
	if _, err := db.ExecContext(ctx, "UPDATE relay_policy_schema SET version = 2"); err != nil {
		t.Fatal(err)
	}
	err = grantTxn(ctx, db, func(tx *sql.Tx) error { return EnsureSchema(ctx, tx) })
	if !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("future schema = %v, want unsupported", err)
	}
}

func TestRelayGrantConcurrentLastSlot(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		capacity Capacity
		limit    error
	}{
		{"total", Capacity{TotalProfiles: 1}, ErrProfileLimit},
		{"external-reservation", Capacity{TotalProfiles: 2, ReservedMembers: 1}, ErrExternalLimit},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			db := newGrantTestDB(t)
			ctx := t.Context()
			now := grantTime()
			const contenders = 8
			start := make(chan struct{})
			outcomes := make(chan error, contenders)
			for index := range contenders {
				go func() {
					<-start
					outcomes <- grantTxn(ctx, db, func(tx *sql.Tx) error {
						return IssueGrant(ctx, tx, now, testGrantPolicy(scenario.capacity), GrantRequest{
							ID: fmt.Sprintf("grant-%d", index), ProfileID: fmt.Sprintf("profile-%d", index),
							Source: OperatorGrant, ExpiresAt: now.Add(time.Hour),
						})
					})
				}()
			}
			close(start)
			var admitted, limits int
			for range contenders {
				switch err := <-outcomes; {
				case err == nil:
					admitted++
				case errors.Is(err, scenario.limit):
					limits++
				default:
					t.Errorf("contender: %v", err)
				}
			}
			if admitted != 1 || limits != contenders-1 {
				t.Fatalf("admitted %d and limited %d, want 1 and %d", admitted, limits, contenders-1)
			}
			expectGrantOccupancy(t, db, now, Occupancy{ActiveProfiles: 1, ExternalProfiles: 1})
		})
	}
}

func TestRelayGrantMembershipDeparturePreservesIndependentOverLimitAccess(t *testing.T) {
	db := newGrantTestDB(t)
	now := grantTime()
	expires := now.Add(time.Hour)
	capacity := Capacity{TotalProfiles: 4, ReservedMembers: 2}
	for _, profile := range []string{"first", "second"} {
		issueTestGrant(t, db, now, capacity, GrantRequest{
			ID: profile + "-grant", ProfileID: profile, Source: OperatorGrant, ExpiresAt: expires,
		}, nil)
	}
	memberGrant := GrantRequest{
		ID: "member-grant", ProfileID: "member", Source: MembershipGrant,
		MembershipIncarnation: "incarnation-1", ExpiresAt: expires,
	}
	issueTestGrant(t, db, now, capacity, memberGrant, nil)
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "second-basis", ProfileID: "member", Source: OperatorGrant, ExpiresAt: expires,
	}, nil)
	expectGrantOccupancy(t, db, now, Occupancy{ActiveProfiles: 3, ExternalProfiles: 2})

	leave := Revocation{MembershipIncarnation: "incarnation-1"}
	revokeTestGrant(t, db, now, leave, nil)
	revokeTestGrant(t, db, now.Add(time.Second), leave, nil)
	expectGrantTier(t, db, now, "member", ExternalAccess)
	expectGrantOccupancy(t, db, now, Occupancy{ActiveProfiles: 3, ExternalProfiles: 3})
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "full", ProfileID: "outside", Source: OperatorGrant, ExpiresAt: expires,
	}, ErrExternalLimit)

	memberGrant.ID = "member-replay"
	issueTestGrant(t, db, now, capacity, memberGrant, ErrMembershipEnded)
	memberGrant.ID, memberGrant.MembershipIncarnation = "member-rejoin", "incarnation-2"
	issueTestGrant(t, db, now, capacity, memberGrant, nil)
	expectGrantTier(t, db, now, "member", MemberAccess)
	expectGrantOccupancy(t, db, now, Occupancy{ActiveProfiles: 3, ExternalProfiles: 2})
}

func TestRelayGrantDelegationCascadeAndLimits(t *testing.T) {
	db := newGrantTestDB(t)
	now := grantTime()
	expires := now.Add(time.Hour)
	capacity := Capacity{TotalProfiles: 12}
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "root", ProfileID: "first", Source: OperatorGrant, ExpiresAt: expires, DelegationDepth: 2,
	}, nil)
	child := GrantRequest{
		ID: "child", ProfileID: "second", Source: DelegatedGrant, ParentID: "root",
		IssuerProfileID: "first", ExpiresAt: expires.Add(-time.Minute), DelegationDepth: 1,
	}
	issueTestGrant(t, db, now, capacity, child, nil)
	issueTestGrant(t, db, now, capacity, child, ErrGrantExists)
	grandchild := GrantRequest{
		ID: "grandchild", ProfileID: "third", Source: DelegatedGrant, ParentID: "child",
		IssuerProfileID: "second", ExpiresAt: child.ExpiresAt,
	}
	issueTestGrant(t, db, now, capacity, grandchild, nil)
	for _, scenario := range []struct {
		name string
		edit func(*GrantRequest)
		want error
	}{
		{"self", func(g *GrantRequest) { g.ProfileID = "second" }, ErrDelegationCycle},
		{"ancestor", func(g *GrantRequest) { g.ProfileID = "first" }, ErrDelegationCycle},
		{"wrong-issuer", func(g *GrantRequest) { g.IssuerProfileID = "third" }, ErrDelegationDenied},
		{"beyond-ttl", func(g *GrantRequest) { g.ExpiresAt = expires }, ErrDelegationDenied},
		{"beyond-depth", func(g *GrantRequest) { g.DelegationDepth = 1 }, ErrDelegationDenied},
		{"no-permission", func(g *GrantRequest) { g.ProfileID, g.ParentID, g.IssuerProfileID = "fourth", "grandchild", "third" }, ErrDelegationDenied},
		{"unknown-parent", func(g *GrantRequest) { g.ParentID = "unknown" }, ErrParentInactive},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			request := grandchild
			request.ID = scenario.name
			scenario.edit(&request)
			issueTestGrant(t, db, now, capacity, request, scenario.want)
		})
	}

	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "alternative", ProfileID: "second", Source: OperatorGrant, ExpiresAt: expires, DelegationDepth: 2,
	}, nil)
	revokeTestGrant(t, db, now, Revocation{GrantID: "missing"}, ErrGrantNotFound)
	revokeTestGrant(t, db, now, Revocation{GrantID: "root"}, nil)
	revokeTestGrant(t, db, now, Revocation{GrantID: "root"}, nil)
	expectGrantTier(t, db, now, "first", NoAccess)
	expectGrantTier(t, db, now, "second", ExternalAccess)
	expectGrantTier(t, db, now, "third", NoAccess)
	grandchild.ID = "stale-delegation"
	issueTestGrant(t, db, now, capacity, grandchild, ErrParentInactive)
	var revoked int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM relay_admission_grants WHERE revoked_at_ms IS NOT NULL").Scan(&revoked); err != nil || revoked != 3 {
		t.Fatalf("revoked rows = %d, %v", revoked, err)
	}
}

func TestRelayGrantParentExpiryFailsClosed(t *testing.T) {
	db := newGrantTestDB(t)
	now := grantTime()
	short := now.Add(time.Minute)
	long := now.Add(time.Hour)
	capacity := Capacity{TotalProfiles: 2}
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "expires", ProfileID: "issuer", Source: OperatorGrant, ExpiresAt: short, DelegationDepth: 1,
	}, nil)
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "independent", ProfileID: "issuer", Source: OperatorGrant, ExpiresAt: long, DelegationDepth: 1,
	}, nil)
	child := GrantRequest{
		ID: "assigned", ProfileID: "friend", Source: DelegatedGrant, ParentID: "expires",
		IssuerProfileID: "issuer", ExpiresAt: short,
	}
	issueTestGrant(t, db, now, capacity, child, nil)
	expectGrantTier(t, db, short.Add(-time.Millisecond), "friend", ExternalAccess)
	expectGrantTier(t, db, short, "friend", NoAccess)
	expectGrantTier(t, db, short, "issuer", ExternalAccess)
	expectGrantOccupancy(t, db, short, Occupancy{ActiveProfiles: 1, ExternalProfiles: 1})

	child.ID, child.ExpiresAt = "post-expiry", long
	issueTestGrant(t, db, short, capacity, child, ErrParentInactive)
	if _, err := db.ExecContext(t.Context(), "UPDATE relay_admission_grants SET expires_at_ms = ? WHERE grant_id = 'assigned'", long.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	expectGrantTier(t, db, short, "friend", NoAccess)
	issueTestGrant(t, db, short, capacity, GrantRequest{
		ID: "uses-freed-slot", ProfileID: "new-client", Source: OperatorGrant, ExpiresAt: long,
	}, nil)
}

func TestRelayGrantRevocationSharesCallerRollback(t *testing.T) {
	db := newGrantTestDB(t)
	ctx := t.Context()
	now := grantTime()
	capacity := Capacity{TotalProfiles: 4}
	if _, err := db.ExecContext(ctx, "CREATE TABLE community_sentinel (active INTEGER); INSERT INTO community_sentinel VALUES (1);"); err != nil {
		t.Fatal(err)
	}
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "membership", ProfileID: "member", Source: MembershipGrant,
		MembershipIncarnation: "tx-membership", ExpiresAt: now.Add(time.Hour), DelegationDepth: 1,
	}, nil)
	issueTestGrant(t, db, now, capacity, GrantRequest{
		ID: "membership-provided", ProfileID: "receiver", Source: DelegatedGrant,
		ParentID: "membership", IssuerProfileID: "member", ExpiresAt: now.Add(time.Hour),
	}, nil)
	interrupted := errors.New("caller rejected Community change")
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE community_sentinel SET active = 0"); err != nil {
			return err
		}
		if err := Revoke(ctx, tx, now, Revocation{MembershipIncarnation: "tx-membership"}); err != nil {
			return err
		}
		tier, err := TierAt(ctx, tx, now, "receiver")
		if err != nil {
			return err
		}
		if tier != NoAccess {
			return fmt.Errorf("tier after in-transaction revoke = %d", tier)
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("departure transaction = %v", err)
	}
	expectGrantTier(t, db, now, "member", MemberAccess)
	expectGrantTier(t, db, now, "receiver", ExternalAccess)
	var active, tombstones int
	if err := db.QueryRowContext(ctx, "SELECT active, (SELECT COUNT(*) FROM relay_membership_revocations) FROM community_sentinel").Scan(&active, &tombstones); err != nil || active != 1 || tombstones != 0 {
		t.Fatalf("rollback left active=%d, tombstones=%d, %v", active, tombstones, err)
	}

	err = grantTxn(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE community_sentinel SET active = 0"); err != nil {
			return err
		}
		return Revoke(ctx, tx, now, Revocation{MembershipIncarnation: "tx-membership"})
	})
	if err != nil {
		t.Fatal(err)
	}
	expectGrantTier(t, db, now, "receiver", NoAccess)
	if err := db.QueryRowContext(ctx, "SELECT active, (SELECT COUNT(*) FROM relay_membership_revocations) FROM community_sentinel").Scan(&active, &tombstones); err != nil || active != 0 || tombstones != 1 {
		t.Fatalf("commit left active=%d, tombstones=%d, %v", active, tombstones, err)
	}
}

func TestRelayGrantRejectsInvalidRequests(t *testing.T) {
	db := newGrantTestDB(t)
	now := grantTime()
	request := GrantRequest{ID: "valid", ProfileID: "profile", Source: OperatorGrant, ExpiresAt: now.Add(time.Hour)}
	for _, edit := range []func(*GrantRequest){
		func(g *GrantRequest) { g.ID = strings.Repeat("a", 129) },
		func(g *GrantRequest) { g.ProfileID = "contains space" },
		func(g *GrantRequest) { g.Source = 0 },
		func(g *GrantRequest) { g.MembershipIncarnation = "not-a-member-basis" },
		func(g *GrantRequest) { g.ExpiresAt = now },
		func(g *GrantRequest) { g.ParentID = "unexpected-parent" },
		func(g *GrantRequest) { g.DelegationDepth = MaxGrantDelegationDepth + 1 },
	} {
		invalid := request
		edit(&invalid)
		issueTestGrant(t, db, now, Capacity{TotalProfiles: 1}, invalid, ErrInvalidGrant)
	}
	revokeTestGrant(t, db, now, Revocation{}, ErrInvalidRevocation)
	revokeTestGrant(t, db, now, Revocation{GrantID: "both", MembershipIncarnation: "both"}, ErrInvalidRevocation)
	expectGrantOccupancy(t, db, now, Occupancy{})
}

func TestRelayGrantProfileLookupUsesIndex(t *testing.T) {
	db := newGrantTestDB(t)
	rows, err := db.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+profileTierQuery,
		sql.Named("now_ms", grantTime().UnixMilli()), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("membership_source", MembershipGrant), sql.Named("member", MemberAccess),
		sql.Named("external", ExternalAccess), sql.Named("profile", "candidate"),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	plan := strings.Join(details, "\n")
	if !strings.Contains(plan, "SEARCH g USING INDEX relay_admission_grants_live_profile") {
		t.Fatalf("profile lookup did not start from the live profile index:\n%s", plan)
	}
}

func TestRelayGrantMembershipRequiresExactEnrollment(t *testing.T) {
	db := newGrantTestDB(t)
	ctx, now := t.Context(), grantTime()
	policy := testGrantPolicy(Capacity{TotalProfiles: 3})
	request := GrantRequest{ID: "member-basis", ProfileID: "bound-relay-profile", Source: MembershipGrant,
		MembershipIncarnation: "enrollment", ExpiresAt: now.Add(time.Hour)}
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return IssueGrant(ctx, tx, now, policy, request)
	}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("unbound membership issuance: %v", err)
	}
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return IssueCommunityGrant(ctx, tx, now, policy, 2, "community-profile", request)
	}); err != nil {
		t.Fatal(err)
	}
	imposter := request
	imposter.ID, imposter.ProfileID = "wrong-grant", "wrong-relay-profile"
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		return IssueCommunityGrant(ctx, tx, now, policy, 2, "community-profile", imposter)
	}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("rebound membership enrollment: %v", err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM relay_community_memberships WHERE incarnation='enrollment'"); err == nil {
		t.Fatal("foreign key allowed a grant to lose its enrollment")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Emulate inconsistent data imported by a writer with foreign keys off.
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF; DELETE FROM relay_community_memberships WHERE incarnation='enrollment'"); err != nil {
		t.Fatal(err)
	}
	expectGrantTier(t, db, now, request.ProfileID, NoAccess)
	expectGrantOccupancy(t, db, now, Occupancy{})
}
