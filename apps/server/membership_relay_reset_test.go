package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayResetTestFixture struct {
	*relaySessionTestFixture
	previous, successor relayAuthorityDatabase
	approved            relayHostAuthorityHead
}

func newRelayResetTestFixture(t *testing.T, fixture *relaySessionTestFixture) relayResetTestFixture {
	t.Helper()
	previous := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	successor := previous
	successor.scope = relaypolicy.FriendCodeScope{RelayID: strings.Repeat("7", 64), GenerationID: strings.Repeat("8", 64)}
	approved, err := planRelayGenesis(t.Context(), successor.scope, strings.Repeat("9", 64))
	if err != nil {
		t.Fatal(err)
	}
	return relayResetTestFixture{fixture, previous, successor, approved}
}

func (fixture relayResetTestFixture) seedOldAuthority(t *testing.T, communityProfile string) relayHostAuthorityHead {
	t.Helper()
	genesis := testRelayAuthorityGenesis(t, fixture.relaySessionTestFixture, fixture.previous)
	proof := signTestRelayRoster(t, newTestMemberSigner(20).root, fixture.key, verifiedRelayRoster{}, fixture.now)
	roster := verifiedTestRelayRoster(t, proof)
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		if err := seedRelayAuthorityFriendRequest(ctx, tx, fixture.relaySessionTestFixture); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO relay_friend_request_publications
			(relay_id, generation_id, requester_id, request_id, broker_sequence) VALUES (?, ?, ?, 'request', 41)`,
			fixture.scope.RelayID, fixture.scope.GenerationID, strings.Repeat("e", 64)); err != nil {
			return err
		}
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, roster.profileID, fixture.now, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			return fmt.Errorf("seed roster: %q, %v", decision, err)
		}
		policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
		if err := relaypolicy.IssueCommunityGrant(ctx, tx, fixture.now, policy, 2, communityProfile, relaypolicy.GrantRequest{
			ID: "membership-basis", ProfileID: strings.Repeat("f", 64), Source: relaypolicy.MembershipGrant,
			MembershipIncarnation: "room-member", ExpiresAt: fixture.now.Add(time.Hour),
		}); err != nil {
			return err
		}
		return relaypolicy.RevokeCommunityMemberships(ctx, tx, fixture.now.Add(time.Millisecond), 2, []string{communityProfile})
	}
	ctx := t.Context()
	old, err := fixture.previous.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.previous.commitPrepared(ctx, genesis, old, mutation); err != nil {
		t.Fatal(err)
	}
	return old
}

func expectRelayResetMetadata(t *testing.T, fixture relayResetTestFixture, retained bool) {
	t.Helper()
	for _, tc := range []struct {
		table string
		count int
	}{
		{"relay_admission_grants", 2}, {"relay_community_memberships", 1}, {"relay_membership_revocations", 1},
		{"relay_friend_codes", 1}, {"relay_friend_code_uses", 1}, {"relay_friend_request_reservations", 1},
		{"relay_friend_request_publications", 1}, {"relay_session_rosters", 1},
	} {
		if !retained {
			tc.count = 0
		}
		var rows int
		if err := fixture.store.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM "+tc.table).Scan(&rows); err != nil || rows != tc.count {
			t.Fatalf("%s rows = %d, %v; want %d", tc.table, rows, err, tc.count)
		}
	}
}

func TestRelayResetClearsOnlyOldGenerationAndDoesNotTrustOldDigest(t *testing.T) {
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	community := bootstrapTestServer(t, fixture.store, newTestMemberSigner(1))
	fixture.seedOldAuthority(t, community.Access.ProfileID)
	expectRelayResetMetadata(t, fixture, true)
	ctx := t.Context()
	var version int
	if err := fixture.store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	// Recovery has independent host approval. The old database need not still
	// match its once-committed digest, but its stored scope must be exact.
	if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_server_authority SET digest=?", strings.Repeat("4", 64)); err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	if err := fixture.successor.resetGeneration(ctx, fixture.previous.scope, fixture.approved); err != nil {
		t.Fatalf("reset with independent new genesis approval: %v", err)
	}
	expectRelayResetMetadata(t, fixture, false)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.successor, fixture.approved, nil)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	if err := fixture.successor.resetGeneration(ctx, fixture.previous.scope, fixture.approved); err != nil {
		t.Fatalf("idempotent reset of exact successor: %v", err)
	}
	var after int
	if err := fixture.store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&after); err != nil || after != version {
		t.Fatalf("Community user_version = %d, %v; want %d", after, err, version)
	}
	tx := fixture.tx(t)
	defer tx.Rollback()
	member, err := fixture.store.sessionIdentity(ctx, tx, community.Token)
	if err != nil || member.ProfileID != community.Access.ProfileID || member.DeviceID != community.Access.DeviceID ||
		member.SessionID != community.Access.SessionID {
		t.Fatalf("existing Community session lost its exact identity: %v", err)
	}
	member, err = loadLegacyRoles(ctx, tx, member)
	if err != nil || member.Role != "admin" {
		t.Fatalf("existing Community administrator role was not preserved: %v", err)
	}
}

func TestRelayResetRejectsWrongApprovalOrPredecessor(t *testing.T) {
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	old := fixture.seedOldAuthority(t, strings.Repeat("c", 64))
	wrongScope := fixture.previous.scope
	wrongScope.GenerationID = strings.Repeat("3", 64)
	wrongApproval := fixture.approved
	wrongApproval.Digest = strings.Repeat("4", 64)
	for _, tc := range []struct {
		name  string
		prior relaypolicy.FriendCodeScope
		head  relayHostAuthorityHead
	}{
		{"wrong previous generation", wrongScope, fixture.approved},
		{"incorrect successor digest", fixture.previous.scope, wrongApproval},
		{"same prior and successor scope", fixture.successor.scope, fixture.approved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := fixture.successor.resetGeneration(t.Context(), tc.prior, tc.head); !errors.Is(err, errRelayServerAuthorityMismatch) {
				t.Fatalf("reset = %v, want scope or checkpoint rejection", err)
			}
			expectRelayResetMetadata(t, fixture, true)
			expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
		})
	}
}

func TestRelayResetRejectsForeignScopedRowsEvenWithoutCheckpoint(t *testing.T) {
	for _, hasPrevious := range []bool{true, false} {
		t.Run(fmt.Sprintf("has previous checkpoint %t", hasPrevious), func(t *testing.T) {
			fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
			var old relayHostAuthorityHead
			if hasPrevious {
				old = testRelayAuthorityGenesis(t, fixture.relaySessionTestFixture, fixture.previous)
			}
			other := *fixture.relaySessionTestFixture
			other.scope.GenerationID = strings.Repeat("3", 64)
			proof := signTestRelayRoster(t, newTestMemberSigner(20).root, fixture.key, verifiedRelayRoster{}, fixture.now)
			roster := verifiedTestRelayRoster(t, proof)
			observeTestRelayRoster(t, &other, roster.profileID, proof, relayRosterAccepted, nil)
			if err := fixture.successor.resetGeneration(t.Context(), fixture.previous.scope, fixture.approved); !errors.Is(err, errRelayServerAuthorityMismatch) {
				t.Fatalf("reset with foreign scope row = %v", err)
			}
			stored, err := loadRelayRoster(t.Context(), fixture.store.db, other.scope, roster.profileID)
			if err != nil || stored.head != roster.head {
				t.Fatalf("foreign scope row changed after a denied reset: %v", err)
			}
			if hasPrevious {
				expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
			} else {
				expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.successor, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
			}
		})
	}
}

func TestRelayResetInstallsApprovedGenesisInPristineDatabase(t *testing.T) {
	fixture := newRelayResetTestFixture(t, newRelaySessionTestFixture(t))
	fixture.successor.scope.RelayID = fixture.previous.scope.RelayID
	approved, err := planRelayGenesis(t.Context(), fixture.successor.scope, fixture.approved.Operation)
	if err != nil {
		t.Fatal(err)
	}
	fixture.approved = approved
	if err := fixture.successor.resetGeneration(t.Context(), fixture.previous.scope, fixture.approved); err != nil {
		t.Fatalf("install approved clean reset with a stable Relay ID on pristine database: %v", err)
	}
	expectRelayResetMetadata(t, fixture, false)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.successor, fixture.approved, nil)
}

func TestRelayResetPreflightsUnexpectedDeleteActions(t *testing.T) {
	for _, tc := range []struct{ name, ddl string }{
		{"trigger", `CREATE TRIGGER relay_reset_test_guard AFTER DELETE ON relay_admission_grants
			BEGIN DELETE FROM sessions; END`},
		{"temporary trigger", `CREATE TEMP TRIGGER relay_reset_test_guard AFTER DELETE ON main.relay_admission_grants
			BEGIN DELETE FROM sessions; END`},
		{"cascading reference", `CREATE TABLE relay_reset_test_guard (
			grant_id TEXT REFERENCES relay_admission_grants(grant_id) ON DELETE CASCADE) STRICT`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
			old := fixture.seedOldAuthority(t, strings.Repeat("c", 64))
			ctx := t.Context()
			if _, err := fixture.store.db.ExecContext(ctx, tc.ddl); err != nil {
				t.Fatal(err)
			}
			if err := fixture.successor.resetGeneration(ctx, fixture.previous.scope, fixture.approved); !errors.Is(err, errRelayServerAuthorityMismatch) {
				t.Fatalf("reset allowed unexpected delete side effects: %v", err)
			}
			expectRelayResetMetadata(t, fixture, true)
			expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
		})
	}
}

func TestRelayResetRollsBackAllDeletesIfNextGenesisCannotCommit(t *testing.T) {
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	old := fixture.seedOldAuthority(t, strings.Repeat("c", 64))
	ctx := t.Context()
	// A synthetic deferred reference fails only when the entire reset commits.
	if _, err := fixture.store.db.ExecContext(ctx, `CREATE TABLE relay_reset_test_guard (
		grant_id TEXT REFERENCES relay_admission_grants(grant_id) DEFERRABLE INITIALLY DEFERRED) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.db.ExecContext(ctx, "INSERT INTO relay_reset_test_guard VALUES ('issuer-grant')"); err != nil {
		t.Fatal(err)
	}
	if err := fixture.successor.resetGeneration(ctx, fixture.previous.scope, fixture.approved); err == nil || !strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		t.Fatalf("expected late SQLite foreign key failure, got %v", err)
	}
	expectRelayResetMetadata(t, fixture, true)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.successor, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
}
