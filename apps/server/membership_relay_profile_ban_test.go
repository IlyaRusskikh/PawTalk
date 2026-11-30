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

func TestRelayHostProfileBanRetiresGrantLineagesAndPreservesCommunity(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	gate.operations = newRelayOperations(fixture.clock)
	if _, err := fixture.runtime.store.db.ExecContext(ctx, "DROP TABLE main."+relaypolicy.ProfileBanTable); err != nil {
		t.Fatal(err)
	}
	if err := gate.ensureRelayProfileBanSchema(ctx); err != nil || fixture.transitions != 0 {
		t.Fatalf("adding the empty ledger changed Host authority: %v, %d", err, fixture.transitions)
	}
	// Schema, four grants and one membership consume all ordinary rows.
	gate.authority.maxRows = 6
	target, dependent := strings.Repeat("a", 64), strings.Repeat("b", 64)
	protection := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 5, ReservedMembers: 2})
	start := fixture.clock
	communityGrant := relaypolicy.GrantRequest{ID: "membership", ProfileID: target, Source: relaypolicy.MembershipGrant,
		MembershipIncarnation: "live-membership", DelegationDepth: 2, ExpiresAt: start.Add(time.Hour)}
	targetGrant := relaypolicy.GrantRequest{ID: "independent-target", ProfileID: target, Source: relaypolicy.OperatorGrant,
		ExpiresAt: start.Add(time.Hour)}
	delegated := relaypolicy.GrantRequest{ID: "derived", ProfileID: dependent, Source: relaypolicy.DelegatedGrant,
		ParentID: communityGrant.ID, IssuerProfileID: target, ExpiresAt: start.Add(30 * time.Minute)}
	independent := relaypolicy.GrantRequest{ID: "independent-dependent", ProfileID: dependent, Source: relaypolicy.OperatorGrant,
		ExpiresAt: start.Add(time.Hour)}
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.IssueCommunityGrant(ctx, tx, start, protection, 3, fixture.member.ProfileID, communityGrant); err != nil {
			return err
		}
		for _, grant := range []relaypolicy.GrantRequest{targetGrant, delegated, independent} {
			if err := relaypolicy.IssueGrant(ctx, tx, start, protection, grant); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var retiredSession, survivingSession [32]byte
	retiredSession[0], survivingSession[0] = 1, 2
	gate.runtime.pending["target-pending"] = relaySessionChallenge{Claim: relaySessionClaim{ProfileID: target}}
	gate.runtime.active[retiredSession] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: dependent}, GrantID: delegated.ID}
	gate.runtime.active[survivingSession] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: dependent}, GrantID: independent.ID}
	attempt := func(operation string, expected int64, banned bool) (relaypolicy.ProfileBan, error) {
		return gate.setRelayProfileBan(ctx, fixture.scope, strings.Repeat(operation, 64), target, expected, banned)
	}
	staleScope := fixture.scope
	staleScope.GenerationID = strings.Repeat("e", 64)
	if _, err := gate.setRelayProfileBan(ctx, staleScope, strings.Repeat("3", 64), target, 0, true); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("wrong generation = %v", err)
	}
	if _, err := fixture.runtime.store.db.ExecContext(ctx, `CREATE TRIGGER test_unsupported_ban_trigger
		AFTER INSERT ON relay_admission_profile_bans BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	if _, err := attempt("3", 0, true); !errors.Is(err, errRelayServerAuthorityMismatch) || fixture.transitions != 2 {
		t.Fatalf("unexpected schema reached Host prepare: %v, transitions = %d", err, fixture.transitions)
	}
	if _, err := fixture.runtime.store.db.ExecContext(ctx, "DROP TRIGGER test_unsupported_ban_trigger"); err != nil {
		t.Fatal(err)
	}
	state, err := attempt("3", 0, true)
	if err != nil || state != (relaypolicy.ProfileBan{Revision: 1, Banned: true}) || fixture.transitions != 4 {
		t.Fatalf("ban = %+v, %v, transitions = %d", state, err, fixture.transitions)
	}
	if _, ok := gate.runtime.active[survivingSession]; !ok || len(gate.runtime.active) != 1 || len(gate.runtime.pending) != 0 {
		t.Fatal("ban did not selectively retire the affected sessions and challenges")
	}
	if _, err := attempt("4", 0, false); !errors.Is(err, relaypolicy.ErrRelayProfileBanChanged) || fixture.transitions != 4 {
		t.Fatalf("stale unban = %v, transitions = %d", err, fixture.transitions)
	}
	if state, err := attempt("4", 1, true); err != nil || !state.Banned || fixture.transitions != 4 {
		t.Fatalf("unchanged ban issued a new Host mutation: %+v, %v", state, err)
	}
	snapshot, ok := gate.operations.snapshot(gate.clock, relayRuntimeStatus{ObservedAtMS: fixture.clock.UnixMilli()})
	if !ok || len(snapshot.Windows) != 1 || snapshot.Windows[0].Counts["grantRevoked"] != 3 {
		t.Fatalf("diagnostics counted rejected, planned or unchanged revocations: %+v", snapshot)
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, grant := range []relaypolicy.GrantRequest{communityGrant, targetGrant, delegated} {
			if expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, fixture.clock.UnixMilli(), grant.ProfileID, grant.ID); err == nil || expiry != 0 {
				t.Fatalf("revoked grant %q remains active: %d %v", grant.ID, expiry, err)
			}
		}
		if expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, fixture.clock.UnixMilli(), dependent, independent.ID); err != nil || expiry == 0 {
			t.Fatalf("independent access disappeared: %d, %v", expiry, err)
		}
		for _, grant := range []relaypolicy.GrantRequest{targetGrant, delegated} {
			grant.ID += "-retry"
			grant.ProfileID = target
			if err := relaypolicy.IssueGrant(ctx, tx, fixture.clock, protection, grant); !errors.Is(err, relaypolicy.ErrRelayProfileBanned) {
				t.Fatalf("banned profile reissue = %v", err)
			}
		}
		communityGrant.ID = "membership-retry"
		if err := relaypolicy.IssueCommunityGrant(ctx, tx, fixture.clock, protection, 3, fixture.member.ProfileID, communityGrant); !errors.Is(err, relaypolicy.ErrRelayProfileBanned) {
			t.Fatalf("membership reissue = %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if current := fixture.openCommunitySession(); current.ProfileID != fixture.member.ProfileID {
		t.Fatal("Relay ban changed Community identity")
	}
	tx, err := fixture.runtime.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM main."+relaypolicy.ProfileBanTable+" WHERE profile_id=?", target); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	_, currentErr := gate.authority.current(ctx, tx)
	if err := tx.Rollback(); err != nil || !errors.Is(currentErr, errRelayServerAuthorityMismatch) {
		t.Fatalf("authority accepted a missing ban: %v, rollback %v", currentErr, err)
	}
	state, err = attempt("4", 1, false)
	if err != nil || state != (relaypolicy.ProfileBan{Revision: 2}) || fixture.transitions != 6 {
		t.Fatalf("unban = %+v, %v, transitions = %d", state, err, fixture.transitions)
	}
	now := fixture.clock
	gate.authority.maxRows++
	replacement := targetGrant
	replacement.ID = "new-exact-grant"
	if _, err := gate.change(ctx, strings.Repeat("5", 64), func(ctx context.Context, tx *sql.Tx) error {
		if expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), target, targetGrant.ID); err == nil || expiry != 0 {
			t.Fatal("unban resurrected the old independent grant")
		}
		return relaypolicy.IssueGrant(ctx, tx, now, protection, replacement)
	}); err != nil {
		t.Fatal(err)
	}
}
