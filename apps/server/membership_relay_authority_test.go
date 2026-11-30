package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func testRelayAuthorityDigest(t *testing.T, fixture *relaySessionTestFixture, authority relayAuthorityDatabase, wantErr error) string {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	digest, err := authority.authorityDigest(t.Context(), tx)
	if !errors.Is(err, wantErr) || (digest == "") != (wantErr != nil) {
		t.Fatalf("project authority: %v, want %v", err, wantErr)
	}
	return digest
}

func TestRelayOptionalAuthorityTablesRequireStrictMainTables(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	tx := fixture.tx(t)
	defer tx.Rollback()
	exec := func(statement string) {
		t.Helper()
		if _, err := tx.ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	exec("DROP TABLE IF EXISTS main.relay_direct_route_permissions")
	exec("CREATE TEMP TABLE relay_direct_route_permissions (id INTEGER)")
	exec("CREATE TABLE unrelated_additive_table (id INTEGER)")
	present, err := relayOptionalAuthorityTables(t.Context(), tx)
	if err != nil || present[relayDirectRoutePermissionTable] {
		t.Fatalf("look up absent main table: present = %v, err = %v", present, err)
	}

	exec("CREATE TABLE main.RELAY_DIRECT_ROUTE_PERMISSIONS (id INTEGER) STRICT")
	present, err = relayOptionalAuthorityTables(t.Context(), tx)
	if err != nil || !present[relayDirectRoutePermissionTable] {
		t.Fatalf("look up strict main table: present = %v, err = %v", present, err)
	}
	exec("DROP TABLE main.relay_direct_route_permissions")
	exec("CREATE TABLE main.relay_direct_route_permissions (id INTEGER)")
	if _, err := relayOptionalAuthorityTables(t.Context(), tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("look up non-strict main table: %v", err)
	}
	exec("DROP TABLE main.relay_direct_route_permissions")
	exec("CREATE VIEW main.relay_direct_route_permissions AS SELECT 1")
	if _, err := relayOptionalAuthorityTables(t.Context(), tx); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("look up main view: %v", err)
	}
}

func testInstallRelayAuthorityGenesis(t *testing.T, fixture *relaySessionTestFixture, authority relayAuthorityDatabase,
	head relayHostAuthorityHead, wantErr error,
) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := authority.installGenesis(t.Context(), tx, head); !errors.Is(err, wantErr) {
		t.Fatalf("install genesis: %v, want %v", err, wantErr)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func testRelayAuthorityGenesis(t *testing.T, fixture *relaySessionTestFixture, authority relayAuthorityDatabase) relayHostAuthorityHead {
	t.Helper()
	head := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("a", 64), Digest: testRelayAuthorityDigest(t, fixture, authority, nil)}
	testInstallRelayAuthorityGenesis(t, fixture, authority, head, nil)
	return head
}

func expectRelayAuthorityCurrent(t *testing.T, fixture *relaySessionTestFixture, authority relayAuthorityDatabase,
	want relayHostAuthorityHead, wantErr error,
) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	current, err := authority.current(t.Context(), tx)
	if !errors.Is(err, wantErr) || current != want {
		t.Fatalf("authority checkpoint = (%+v, %v), want (%+v, %v)", current, err, want, wantErr)
	}
}

func TestRelayAuthorityDatabaseGenesisBindsSingleScope(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	digest := sha256.New()
	writeFrame := func(fields ...string) {
		t.Helper()
		frame, err := signatureFrame(fields...)
		if err != nil {
			t.Fatal(err)
		}
		digest.Write(frame)
	}
	writeFrame("pawtalk-relay-server-authority-prototype-v1", fixture.scope.RelayID, fixture.scope.GenerationID)
	var schemaVersion int
	if err := fixture.store.db.QueryRowContext(t.Context(), "SELECT version FROM relay_policy_schema WHERE id=1").Scan(&schemaVersion); err != nil {
		t.Fatal(err)
	}
	writeFrame("table", "schema")
	writeFrame("row", fmt.Sprintf("[1,%d]", schemaVersion))
	for _, table := range []string{"grants", "memberships", "membership-revocations", "friend-codes", "friend-code-uses", "device-rosters"} {
		writeFrame("table", table)
	}
	approved := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("a", 64), Digest: hex.EncodeToString(digest.Sum(nil))}
	wrong := approved
	wrong.Digest = strings.Repeat("f", 64)
	testInstallRelayAuthorityGenesis(t, fixture, authority, wrong, errRelayServerAuthorityMismatch)
	expectRelayAuthorityCurrent(t, fixture, authority, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	testInstallRelayAuthorityGenesis(t, fixture, authority, approved, nil)
	testInstallRelayAuthorityGenesis(t, fixture, authority, approved, errRelayServerAuthorityMismatch)

	other := authority
	other.scope.GenerationID = strings.Repeat("3", 64)
	otherApproved := approved
	otherApproved.Digest = testRelayAuthorityDigest(t, fixture, other, nil)
	if otherApproved.Digest == approved.Digest {
		t.Fatal("an empty checkpoint digest did not bind the generation")
	}
	testInstallRelayAuthorityGenesis(t, fixture, other, otherApproved, errRelayServerAuthorityMismatch)
	expectRelayAuthorityCurrent(t, fixture, other, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	expectRelayAuthorityCurrent(t, fixture, authority, approved, nil)
}

func TestRelayAuthorityDatabaseGenesisRejectsExistingDataEvenWithExactDigest(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	issueRelayRosterTestGrant(t, fixture, "old-grant", fixture.claim.ProfileID)
	approved := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("a", 64), Digest: testRelayAuthorityDigest(t, fixture, authority, nil)}
	testInstallRelayAuthorityGenesis(t, fixture, authority, approved, errRelayServerAuthorityMismatch)
	expectRelayAuthorityCurrent(t, fixture, authority, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	expectRelayAuthorityGrantCount(t, fixture, 1)
}

func relayAuthorityTestGrantMutation(fixture *relaySessionTestFixture, ids ...string) relayAuthorityMutation {
	return func(ctx context.Context, tx *sql.Tx) error {
		for _, id := range ids {
			if err := relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
				relaypolicy.GrantRequest{ID: id, ProfileID: fixture.claim.ProfileID, Source: relaypolicy.OperatorGrant,
					ExpiresAt: fixture.now.Add(time.Hour)}); err != nil {
				return err
			}
		}
		return nil
	}
}

func expectRelayAuthorityGrantCount(t *testing.T, fixture *relaySessionTestFixture, want int) {
	t.Helper()
	var count int
	if err := fixture.store.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM relay_admission_grants").Scan(&count); err != nil || count != want {
		t.Fatalf("grant rows = %d, %v, want %d", count, err, want)
	}
}

func TestRelayAuthorityDatabasePlanAndPreparedCommit(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	ctx := t.Context()
	op := strings.Repeat("b", 64)
	mutation := relayAuthorityTestGrantMutation(fixture, "grant-a", "grant-b")
	prepared, err := authority.plan(ctx, genesis, op, mutation)
	if err != nil || prepared.Revision != 2 || prepared.Operation != op || prepared.Digest == genesis.Digest {
		t.Fatalf("plan = (%+v, %v)", prepared, err)
	}
	reversed, err := authority.plan(ctx, genesis, op, relayAuthorityTestGrantMutation(fixture, "grant-b", "grant-a"))
	if err != nil || reversed != prepared {
		t.Fatalf("reordered inserts changed prepared authority: %v", err)
	}
	expectRelayAuthorityGrantCount(t, fixture, 0)
	expectRelayAuthorityCurrent(t, fixture, authority, genesis, nil)

	wrong := prepared
	wrong.Digest = genesis.Digest
	if err := authority.commitPrepared(ctx, genesis, wrong, mutation); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("commit with wrong prepared digest = %v", err)
	}
	if err := authority.commitPrepared(ctx, genesis, prepared, relayAuthorityTestGrantMutation(fixture, "different-grant")); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("commit with different mutation = %v", err)
	}
	failed := errors.New("fixture mutation failed after writing")
	if err := authority.commitPrepared(ctx, genesis, prepared, func(ctx context.Context, tx *sql.Tx) error {
		if err := mutation(ctx, tx); err != nil {
			return err
		}
		return failed
	}); !errors.Is(err, failed) {
		t.Fatalf("commit with failed mutation = %v", err)
	}
	expectRelayAuthorityGrantCount(t, fixture, 0)
	expectRelayAuthorityCurrent(t, fixture, authority, genesis, nil)

	if _, err := fixture.store.db.ExecContext(ctx, `CREATE TRIGGER reject_relay_checkpoint AFTER UPDATE ON relay_server_authority
		BEGIN SELECT RAISE(ABORT, 'fixture rejects authority checkpoint'); END`); err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, prepared, mutation); err == nil || !strings.Contains(err.Error(), "fixture rejects authority checkpoint") {
		t.Fatalf("commit with failed checkpoint write = %v", err)
	}
	expectRelayAuthorityGrantCount(t, fixture, 0)
	expectRelayAuthorityCurrent(t, fixture, authority, genesis, nil)
	if _, err := fixture.store.db.ExecContext(ctx, "DROP TRIGGER reject_relay_checkpoint"); err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, prepared, mutation); err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityGrantCount(t, fixture, 2)
	expectRelayAuthorityCurrent(t, fixture, authority, prepared, nil)
	if err := authority.commitPrepared(ctx, genesis, prepared, func(context.Context, *sql.Tx) error {
		t.Error("stale predecessor reached the mutation")
		return failed
	}); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("replay against stale predecessor = %v", err)
	}
	bounded := authority
	bounded.maxRows = 3
	expectRelayAuthorityCurrent(t, fixture, bounded, prepared, nil)
	bounded.maxRows = 2
	expectRelayAuthorityCurrent(t, fixture, bounded, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
}

func seedRelayAuthorityFriendRequest(ctx context.Context, tx *sql.Tx, fixture *relaySessionTestFixture) error {
	if err := relayAuthorityTestGrantMutation(fixture, "issuer-grant")(ctx, tx); err != nil {
		return err
	}
	// Replay the same synthetic issued code in plan and commit.
	secret := sha256.Sum256([]byte("fixture-only deterministic bearer"))
	digest := sha256.Sum256(secret[:])
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_friend_codes
		(relay_id, generation_id, code_id, code_digest, recipient_id, issuer_grant_id, issued_at_ms, expires_at_ms, use_limit)
		VALUES (?, ?, 'code', ?, ?, 'issuer-grant', ?, ?, 1)`, fixture.scope.RelayID, fixture.scope.GenerationID,
		digest[:], fixture.claim.ProfileID, fixture.now.UnixMilli(), fixture.now.Add(time.Hour).UnixMilli()); err != nil {
		return err
	}
	_, err := relaypolicy.ReserveFriendRequest(ctx, tx, fixture.scope, fixture.now, b64.EncodeToString(secret[:]),
		relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 32, MaxReservedBytes: 32, MaxReservations: 1},
		relaypolicy.FriendRequestEnvelope{RequesterID: strings.Repeat("e", 64), RecipientID: fixture.claim.ProfileID,
			RequestID: "request", QueueExpiresAt: fixture.now.Add(15 * time.Minute), Ciphertext: []byte("synthetic ciphertext")})
	return err
}

func seedRelayAuthoritySignalPreKey(ctx context.Context, tx *sql.Tx, fixture *relaySessionTestFixture) error {
	inserted, err := relaypolicy.RecordSignalPreKey(ctx, tx, fixture.scope, fixture.now, relaypolicy.SignalPreKeyPublication{
		ProfileID: fixture.claim.ProfileID, DeviceID: fixture.claim.DeviceID, RosterHead: fixture.claim.RosterHead,
		GrantID: "issuer-grant", ECPreKeyID: 1, PQPreKeyID: 2,
		ExpiresAtMS: fixture.now.Add(time.Minute).UnixMilli(), Proof: `{"fixture":"checkpoint-only"}`,
	}, 8, 4)
	if err != nil || !inserted {
		return fmt.Errorf("seed authority publication: inserted=%t, err=%v", inserted, err)
	}
	return nil
}

func TestRelayAuthorityDatabaseRejectsChangesBehindCheckpoint(t *testing.T) {
	for _, tc := range []struct{ name, update string }{
		{"grant", "UPDATE relay_admission_grants SET expires_at_ms = expires_at_ms - 1"},
		{"roster", "UPDATE relay_session_rosters SET quarantined = 1"},
		{"consumed use", "UPDATE relay_friend_code_uses SET expires_at_ms = expires_at_ms - 1"},
		{"missing prekey publication", "DELETE FROM relay_signal_prekey_publications"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRelayRosterTestFixture(t)
			proof := signTestRelayRoster(t, newTestMemberSigner(20).root, fixture.key, verifiedRelayRoster{}, fixture.now)
			roster := verifiedTestRelayRoster(t, proof)
			authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
			genesis := testRelayAuthorityGenesis(t, fixture, authority)
			ctx := t.Context()
			mutation := func(ctx context.Context, tx *sql.Tx) error {
				if err := seedRelayAuthorityFriendRequest(ctx, tx, fixture); err != nil {
					return err
				}
				if err := seedRelayAuthoritySignalPreKey(ctx, tx, fixture); err != nil {
					return err
				}
				decision, err := observeRelayRoster(ctx, tx, fixture.scope, roster.profileID, fixture.now, 15*time.Minute, 4, proof,
					func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
						return nil
					})
				if decision != relayRosterAccepted && err == nil {
					return fmt.Errorf("seed roster: %q", decision)
				}
				return err
			}
			head, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
			if err != nil {
				t.Fatal(err)
			}
			if err := authority.commitPrepared(ctx, genesis, head, mutation); err != nil {
				t.Fatal(err)
			}
			// The reservation journal belongs to broker reconciliation, not authority.
			if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_friend_request_reservations SET ciphertext_bytes = ciphertext_bytes + 1"); err != nil {
				t.Fatal(err)
			}
			expectRelayAuthorityCurrent(t, fixture, authority, head, nil)
			result, err := fixture.store.db.ExecContext(ctx, tc.update)
			if err != nil {
				t.Fatal(err)
			}
			if count, err := result.RowsAffected(); err != nil || count != 1 {
				t.Fatalf("fixture changed %d rows, %v, want one", count, err)
			}
			var persisted string
			if err := fixture.store.db.QueryRowContext(ctx, "SELECT digest FROM relay_server_authority").Scan(&persisted); err != nil || persisted != head.Digest {
				t.Fatalf("fixture accidentally rewrote checkpoint: %v", err)
			}
			expectRelayAuthorityCurrent(t, fixture, authority, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
		})
	}
}

func TestRelayAuthorityDatabaseChecksHostAgainstCurrentWriter(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	runtime := fixture.runtime(t, nil)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	project := "pawtalk-012345abcdef"
	ctx := t.Context()
	_, _, secret, _ := relayHostObservationFixture()
	observation, err := queryRelayHostObservation(ctx, runtime.hostBinding(project), genesis, secret, func() time.Time { return fixture.now },
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return validRelayHostTestResponse(t, secret, request), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	verify := func(runtime *relaySessionRuntime, project string, want error) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		if err := authority.verifyHost(ctx, tx, runtime, project, observation); !errors.Is(err, want) {
			t.Fatalf("verify host = %v, want %v", err, want)
		}
	}
	verify(runtime, project, nil)
	verify(runtime, "pawtalk-fedcba543210", errRelayHostObservationDenied)
	verify(fixture.runtime(t, nil), project, errRelayHostObservationDenied)
	mutation := relayAuthorityTestGrantMutation(fixture, "new-grant")
	prepared, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, prepared, mutation); err != nil {
		t.Fatal(err)
	}
	verify(runtime, project, errRelayHostObservationDenied)
}
