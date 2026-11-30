//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayGrantActivityAnchorsExactLineageAndProjectsConfiguredInactivity(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	issued := fixture.clock
	day := 24 * time.Hour
	if err := gate.ensureGrantActivitySchema(ctx); err != nil || fixture.transitions != 0 {
		t.Fatalf("empty activity storage changed the published authority: %v", err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	profile, child := strings.Repeat("a", 64), strings.Repeat("b", 64)
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	policy.Grants.MaxLifetime = 365 * day
	expires := issued.Add(180 * day)
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, request := range []relaypolicy.GrantRequest{
			{ID: "active-basis", ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: expires, DelegationDepth: 1},
			{ID: "idle-alternate", ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: expires},
			{ID: "idle-child", ProfileID: child, Source: relaypolicy.DelegatedGrant,
				ParentID: "active-basis", IssuerProfileID: profile, ExpiresAt: expires},
		} {
			if err := relaypolicy.IssueGrant(ctx, tx, issued, policy, request); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fixture.clock = issued.Add(80 * day)
	observed := fixture.clock.UnixMilli()
	gate.recordGrantActivity(profile, "active-basis", relaypolicy.GrantActivity{ConnectedMS: observed})
	gate.recordGrantActivity(profile, "active-basis", relaypolicy.GrantActivity{ConnectedMS: observed - 1, SentMS: observed - 2})
	if _, err := gate.readInactiveGrantCandidates(ctx, issued, 0); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("candidate read crossed outstanding observations: %v", err)
	}
	if err := gate.flushGrantActivity(ctx); err != nil || fixture.transitions != 4 {
		t.Fatalf("coalesced observations did not complete one Host transition: %v (%d)", err, fixture.transitions)
	}
	gate.recordGrantActivity(profile, "active-basis", relaypolicy.GrantActivity{ConnectedMS: observed - 1})
	if err := gate.flushGrantActivity(ctx); err != nil || fixture.transitions != 4 {
		t.Fatalf("older activity changed the protected head: %v (%d)", err, fixture.transitions)
	}
	fixture.clock = issued.Add(90 * day).Add(-time.Millisecond)
	if candidates, err := gate.readInactiveGrantCandidates(ctx, issued, 0); err != nil || len(candidates) != 0 {
		t.Fatalf("legacy grants were marked early: %+v, %v", candidates, err)
	}
	fixture.clock = issued.Add(90 * day)
	candidates, err := gate.readInactiveGrantCandidates(ctx, issued, 0)
	if err != nil || len(candidates) != 2 || candidates[0].GrantID != "idle-alternate" || candidates[1].GrantID != "idle-child" ||
		candidates[1].Source != relaypolicy.DelegatedGrant || candidates[0].ExpiresMS != expires.UnixMilli() {
		t.Fatalf("activity renewed an independent or dependent basis, or changed hard expiry: %+v, %v", candidates, err)
	}
	if candidates, err := gate.readInactiveGrantCandidates(ctx, issued.Add(day), 0); err != nil || len(candidates) != 0 {
		t.Fatalf("explicit later coverage did not protect unobserved data: %+v, %v", candidates, err)
	}
	if candidates, err := gate.readInactiveGrantCandidates(ctx, issued, 120*day); err != nil || len(candidates) != 0 {
		t.Fatalf("configured inactivity was ignored: %+v, %v", candidates, err)
	}
	if fixture.transitions != 4 {
		t.Fatal("an advisory candidate projection changed admission")
	}
	clock := fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, clock, relaypolicy.Revocation{GrantID: "idle-alternate"})
	}); err != nil {
		t.Fatal(err)
	}
	gate.recordGrantActivity(profile, "idle-alternate", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	if err := gate.flushGrantActivity(ctx); err != nil || fixture.transitions != 6 {
		t.Fatalf("a stale receipt extended a revoked grant: %v (%d)", err, fixture.transitions)
	}
	tx, err := gate.authority.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_grant_activity SET connected_ms=connected_ms-1`); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.authority.current(ctx, tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("rolled-back timestamps were accepted as current authority: %v", err)
	}
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := clearPreviousRelayState(ctx, tx, fixture.scope); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_grant_activity`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("reset retained former scope's activity: %d, %v", rows, err)
	}
}

func TestRelayGrantActivityLosesNoFenceOnUnconfirmedFinalize(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	if err := gate.ensureGrantActivitySchema(ctx); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	profile := strings.Repeat("a", 64)
	now := fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: "exact-basis", ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	complete := gate.transition
	gate.transition = func(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
		reply, err := complete(ctx, request)
		if err == nil && request.Action == relayHostFinalize {
			return relayHostObservationResponse{}, errRelayHostObservationDenied
		}
		return reply, err
	}
	gate.recordGrantActivity(profile, "exact-basis", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	if err := gate.flushGrantActivity(ctx); !errors.Is(err, errRelayHostObservationDenied) || !gate.runtime.authorityUncertain ||
		len(gate.grantActivity.pending) != 1 {
		t.Fatalf("lost final confirmation did not hold the safe fence and observation: %v", err)
	}
	if _, err := gate.readInactiveGrantCandidates(ctx, now, time.Millisecond); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("uncertain Host state exposed an inactivity candidate: %v", err)
	}
}
