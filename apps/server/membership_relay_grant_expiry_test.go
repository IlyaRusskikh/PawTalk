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

func TestRelayHostGrantExpiryRequiresExactScopeAndCurrentOperator(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	target := strings.Repeat("a", 64)
	issuedAt := fixture.clock
	expiresAt := issuedAt.Add(time.Hour)
	request := relaypolicy.GrantRequest{ID: "expiry-target", ProfileID: target, Source: relaypolicy.OperatorGrant, ExpiresAt: expiresAt}
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	head, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, issuedAt, policy, request)
	})
	if err != nil {
		t.Fatal(err)
	}

	intent := relayGrantExpiryIntent{
		Scope: fixture.scope, ExpectedHead: head, Operation: strings.Repeat("3", 64), ProfileID: target,
		Change: relaypolicy.GrantExpiryChange{GrantID: request.ID, ExpectedExpiresAt: expiresAt, ExpiresAt: expiresAt.Add(-time.Minute)},
	}
	calls := 0
	explicitScope := false
	authorize := func(ctx context.Context, tx *sql.Tx, current relayGrantExpiryIntent) error {
		calls++
		_, principal, err := fixture.runtime.store.runtimeIdentityForToken(ctx, tx, fixture.member.Token)
		if err != nil {
			return err
		}
		if !explicitScope || principal.DeviceID != fixture.member.DeviceID || current != intent {
			return errRelayHostObservationDenied
		}
		return nil
	}
	if _, err := gate.changeRelayGrantExpiry(ctx, intent, policy.Grants, authorize); !errors.Is(err, errRelayHostObservationDenied) ||
		fixture.transitions != 2 || calls != 1 {
		t.Fatalf("unassigned Community actor reached Host prepare: %v, %d transitions, %d checks", err, fixture.transitions, calls)
	}
	explicitScope = true
	wrongHead := intent
	wrongHead.ExpectedHead = fixture.initial
	if _, err := gate.changeRelayGrantExpiry(ctx, wrongHead, policy.Grants, authorize); !errors.Is(err, errRelayHostObservationDenied) ||
		fixture.transitions != 2 || calls != 1 {
		t.Fatalf("stale head reached authorization: %v, %d transitions, %d checks", err, fixture.transitions, calls)
	}
	successor, err := gate.changeRelayGrantExpiry(ctx, intent, policy.Grants, authorize)
	if err != nil || successor.Revision != head.Revision+1 || successor.Operation != intent.Operation ||
		fixture.transitions != 4 || calls != 3 {
		t.Fatalf("edit = %+v, %v, %d transitions, %d checks", successor, err, fixture.transitions, calls)
	}
	if _, err := gate.changeRelayGrantExpiry(ctx, intent, policy.Grants, authorize); !errors.Is(err, errRelayHostObservationDenied) ||
		fixture.transitions != 4 || calls != 3 {
		t.Fatalf("replayed edit: %v, %d transitions, %d checks", err, fixture.transitions, calls)
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, fixture.clock.UnixMilli(), target, request.ID)
		if err != nil || expiry != intent.Change.ExpiresAt.UnixMilli() {
			t.Fatalf("confirmed deadline = %d, %v", expiry, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
