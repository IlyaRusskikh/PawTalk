package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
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

func TestRelayResetTracksFriendDecisionHeadsAsScopedOptionalState(t *testing.T) {
	for _, list := range [][]string{relayOptionalMailboxTables, relayResetTables, relayScopedResetTables} {
		if !slices.Contains(list, relayFriendDecisionHeadsTable) ||
			!slices.Contains(list, relayFriendDecisionLineageTable) {
			t.Fatal("friend decision heads or lineage missing from a reset, scope, or compatibility list")
		}
	}
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	tx, err := fixture.store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := requireEmptyRelayResetTables(t.Context(), tx); err != nil {
		t.Fatalf("pristine relay database is not empty: %v", err)
	}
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
		if err := seedRelayAuthoritySignalPreKey(ctx, tx, fixture.relaySessionTestFixture); err != nil {
			return err
		}
		if err := fixture.seedPreKeyClaim(ctx, tx); err != nil {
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
		renewed := proof
		renewed.Record.Revision = 2
		renewed.Record.Predecessor = roster.head
		renewed = signTestRelayRosterRecord(t, renewed, fixture.key)
		decision, err = observeRelayRoster(ctx, tx, fixture.scope, roster.profileID, fixture.now, 15*time.Minute, 4, renewed,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			return fmt.Errorf("renew roster: %q, %v", decision, err)
		}
		policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
		if err := relaypolicy.IssueCommunityGrant(ctx, tx, fixture.now, policy, 2, communityProfile, relaypolicy.GrantRequest{
			ID: "membership-basis", ProfileID: strings.Repeat("f", 64), Source: relaypolicy.MembershipGrant,
			MembershipIncarnation: "room-member", ExpiresAt: fixture.now.Add(time.Hour),
		}); err != nil {
			return err
		}
		if _, _, err := relaypolicy.SetProfileBan(ctx, tx, fixture.now, strings.Repeat("3", 64), 0, true); err != nil {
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

func (fixture relayResetTestFixture) seedPreKeyClaim(ctx context.Context, tx *sql.Tx) error {
	senderID := strings.Repeat("e", 64)
	senderGrant := "reset-prekey-sender"
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	if err := relaypolicy.IssueGrant(ctx, tx, fixture.now, policy, relaypolicy.GrantRequest{
		ID: senderGrant, ProfileID: senderID, Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Hour),
	}); err != nil {
		return err
	}
	secret := sha256.Sum256([]byte("fixture-only reset claim bearer"))
	_, err := relaypolicy.RecordFriendCode(ctx, tx, fixture.scope, fixture.now,
		relaypolicy.FriendCodeLimits{MaxStoredCodes: 4, MaxUsesPerCode: 1, MaxLifetime: time.Hour},
		relaypolicy.FriendCodeIssue{CodeID: "reset-claim-code", RecipientID: fixture.claim.ProfileID,
			IssuerGrantID: "issuer-grant", UseLimit: 1}, sha256.Sum256(secret[:]))
	if err != nil {
		return err
	}
	result, err := relaypolicy.ClaimSignalPreKey(ctx, tx, fixture.scope, fixture.now, relaypolicy.SignalPreKeyClaim{
		RequesterID: senderID, RequesterDeviceID: strings.Repeat("f", 64), RequesterGrantID: senderGrant,
		RecipientID: fixture.claim.ProfileID, RecipientDeviceID: fixture.claim.DeviceID,
		RecipientRosterHead: fixture.claim.RosterHead, RequestID: strings.Repeat("9", 64),
		FriendCode: b64.EncodeToString(secret[:]),
	})
	if err != nil || !result.Inserted {
		return fmt.Errorf("seed prekey claim: inserted=%t, err=%v", result.Inserted, err)
	}
	requestID := strings.Repeat("9", 64)
	ciphertext := []byte("fixture-only addressed ciphertext")
	_, err = relaypolicy.ReserveFriendRequest(ctx, tx, fixture.scope, fixture.now, b64.EncodeToString(secret[:]),
		relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 64, MaxReservedBytes: 128, MaxReservations: 2},
		relaypolicy.FriendRequestEnvelope{RequesterID: senderID, RequesterDeviceID: strings.Repeat("f", 64),
			RequesterGrantID: senderGrant, RecipientID: fixture.claim.ProfileID, RecipientDeviceID: fixture.claim.DeviceID,
			RecipientRosterHead: fixture.claim.RosterHead, RequirePreKeyClaim: true, RequestID: requestID,
			SenderSignalProof: `{"fixture":"authenticated-before-reset"}`,
			SenderRoster:      `{"fixture":"sender-roster-before-reset"}`, SenderRosterVerifiedAtMS: fixture.now.UnixMilli(),
			QueueExpiresAt: fixture.now.Add(time.Minute), Ciphertext: ciphertext})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_friend_request_publications
		(relay_id, generation_id, requester_id, request_id, broker_sequence) VALUES (?, ?, ?, ?, 42)`,
		fixture.scope.RelayID, fixture.scope.GenerationID, senderID, requestID); err != nil {
		return err
	}
	_, err = relaypolicy.AcknowledgeFriendRequest(ctx, tx, fixture.scope, fixture.now, relaypolicy.FriendRequestDeliveryTarget{
		RequesterID: senderID, RequestID: requestID, RecipientID: fixture.claim.ProfileID,
		RecipientDeviceID: fixture.claim.DeviceID, RequireAddress: true,
	}, "issuer-grant", sha256.Sum256(ciphertext))
	if err != nil {
		return err
	}
	_, _, err = relaypolicy.ReserveFriendResolution(ctx, tx, fixture.scope, fixture.now,
		relaypolicy.FriendRequestInboxKey{RequesterID: senderID, RequestID: requestID},
		relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 64, MaxReservedBytes: 256, MaxReservations: 3},
		fixture.now.Add(time.Minute), []byte("fixture-only response ciphertext"))
	return err
}

func expectRelayResetMetadata(t *testing.T, fixture relayResetTestFixture, retained bool) {
	t.Helper()
	for _, tc := range []struct {
		table string
		count int
	}{
		{"relay_admission_grants", 3}, {"relay_community_memberships", 1}, {"relay_membership_revocations", 1},
		{relaypolicy.ProfileBanTable, 1},
		{"relay_friend_codes", 2}, {"relay_friend_code_uses", 2}, {"relay_friend_request_reservations", 2},
		{"relay_friend_request_publications", 2}, {"relay_session_rosters", 1},
		{relaypolicy.SignalPreKeyPublicationTable, 1}, {relaypolicy.SignalPreKeyClaimTable, 1},
		{relaypolicy.FriendRequestAddressTable, 1}, {relaypolicy.FriendRequestSettlementTable, 1},
		{relaypolicy.FriendRequestSenderRosterTable, 1},
		{relaypolicy.FriendResolutionTable, 1},
		{relayRosterHistoryTable, 1},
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

func provisionResetTestMailboxBudget(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope) (relaypolicy.DeviceMailboxBrokerBudget, error) {
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		return relaypolicy.DeviceMailboxBrokerBudget{}, err
	}
	budget := relaypolicy.DeviceMailboxBrokerBudget{
		StreamID: stream, MaxRecords: 4, MaxBytes: 1024, PayloadOverheadBytes: 20, MarkerBytes: 16,
	}
	return budget, relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, budget)
}

func writeResetTestMailboxBrokerSlot(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope) error {
	if _, err := provisionResetTestMailboxBudget(ctx, tx, scope); err != nil {
		return err
	}
	// A retained broker slot can outlive its mailbox envelope.
	_, err := tx.ExecContext(ctx, `INSERT INTO relay_device_mailbox_broker_slots
		(relay_id, generation_id, sender_id, sender_device_id, envelope_id, charged_bytes)
		VALUES (?, ?, ?, ?, ?, 40)`, scope.RelayID, scope.GenerationID,
		strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64))
	return err
}

func seedResetTestMailboxBrokerSlot(t *testing.T, fixture relayResetTestFixture, predecessor relayHostAuthorityHead) relayHostAuthorityHead {
	t.Helper()
	ctx := t.Context()
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		return writeResetTestMailboxBrokerSlot(ctx, tx, fixture.previous.scope)
	}
	head, err := fixture.previous.plan(ctx, predecessor, strings.Repeat("d", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.previous.commitPrepared(ctx, predecessor, head, mutation); err != nil {
		t.Fatal(err)
	}
	return head
}

func expectRelayResetMailboxBrokerRows(t *testing.T, fixture relayResetTestFixture, budgets, slots int) {
	t.Helper()
	var gotBudgets, gotSlots int
	err := fixture.store.db.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM relay_device_mailbox_broker_budget),
		(SELECT count(*) FROM relay_device_mailbox_broker_slots)`).Scan(&gotBudgets, &gotSlots)
	if err != nil || gotBudgets != budgets || gotSlots != slots {
		t.Fatalf("mailbox broker budgets/slots = %d/%d, %v; want %d/%d", gotBudgets, gotSlots, err, budgets, slots)
	}
}

func TestRelayResetClearsOnlyOldGenerationAndDoesNotTrustOldDigest(t *testing.T) {
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	community := bootstrapTestServer(t, fixture.store, newTestMemberSigner(1))
	old := fixture.seedOldAuthority(t, community.Access.ProfileID)
	expectRelayResetMetadata(t, fixture, true)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
	ctx := t.Context()
	var version int
	if err := fixture.store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	// Response reservation metadata participates in the host digest even
	// though physical broker state can be reconciled without a host write.
	if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_friend_resolutions SET broker_sequence=43"); err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
	if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_friend_resolutions SET ciphertext_bytes=ciphertext_bytes+1"); err != nil {
		t.Fatal(err)
	}
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_friend_resolutions SET ciphertext_bytes=ciphertext_bytes-1"); err != nil {
		t.Fatal(err)
	}
	// A historical verification timestamp is covered by the authority digest.
	// Recovery has independent approval and can still retire that exact scope.
	if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_friend_request_sender_rosters SET verified_at_ms=verified_at_ms+1"); err != nil {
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

func TestRelayResetClearsOpaquePreacceptRowsAndRejectsForeignScope(t *testing.T) {
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	fixture.seedOldAuthority(t, strings.Repeat("c", 64))
	ctx := t.Context()
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	scope := fixture.previous.scope
	insertCapability := func(generation string) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_opaque_capabilities
			(relay_id,generation_id,secret_digest,request_id,sender_id,sender_device_id,sender_grant_id,
			recipient_id,recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms)
			VALUES (?,?,zeroblob(32),'request','sender','device-a','grant-a','recipient','device-b','grant-b',1,2)`,
			scope.RelayID, generation); err != nil {
			t.Fatal(err)
		}
	}
	insertCapability(strings.Repeat("f", 64))
	if err := requireRelayResetScopeRows(ctx, tx, scope); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("foreign pre-accept scope accepted: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM main.relay_friend_opaque_capabilities`); err != nil {
		t.Fatal(err)
	}
	insertCapability(scope.GenerationID)
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_opaque_events
		(relay_id,generation_id,event_id,secret_digest,sender_id,sender_device_id,
		recipient_id,recipient_device_id,ciphertext_digest,ciphertext_bytes,expires_at_ms)
		VALUES (?,?,'event',zeroblob(32),'sender','device-a','recipient','device-b',zeroblob(32),1,2)`,
		scope.RelayID, scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_opaque_receipts
		(relay_id,generation_id,event_id,receipt_id,sender_id,sender_device_id,
		recipient_id,recipient_device_id,ciphertext_digest,ciphertext_bytes,expires_at_ms)
		VALUES (?,?,'event','receipt','recipient','device-b','sender','device-a',zeroblob(32),1,2)`,
		scope.RelayID, scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	if err := clearPreviousRelayState(ctx, tx, scope); err != nil {
		t.Fatalf("clear old pre-accept generation: %v", err)
	}
	if err := requireEmptyRelayResetTables(ctx, tx); err != nil {
		t.Fatalf("old pre-accept rows survived reset: %v", err)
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
	old = seedResetTestMailboxBrokerSlot(t, fixture, old)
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
	expectRelayResetMailboxBrokerRows(t, fixture, 1, 1)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.successor, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
}

func TestRelayResetClearsDeviceMailboxAndAcceptsLegacySchema(t *testing.T) {
	for _, schema := range []string{"current", "pre-mailbox", "pre-broker-budget", "case-variant"} {
		t.Run(schema, func(t *testing.T) {
			fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
			community := bootstrapTestServer(t, fixture.store, newTestMemberSigner(1))
			ctx := t.Context()
			genesis := testRelayAuthorityGenesis(t, fixture.relaySessionTestFixture, fixture.previous)
			if schema == "pre-mailbox" {
				if _, err := fixture.store.db.ExecContext(ctx, `DROP TABLE relay_device_mailbox_attachments;
					DROP TABLE relay_device_mailbox_route_revision;
					DROP TABLE relay_device_mailbox_broker_slots;
					DROP TABLE relay_device_mailbox_broker_budget; DROP TABLE relay_device_mailbox_released;
					DROP TABLE relay_device_mailbox_ack; DROP TABLE relay_device_mailbox`); err != nil {
					t.Fatal(err)
				}
			} else {
				mutation := func(ctx context.Context, tx *sql.Tx) error {
					limits := relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 64, MaxReservedBytes: 64, MaxReservations: 1}
					if schema != "pre-broker-budget" {
						budget, err := provisionResetTestMailboxBudget(ctx, tx, fixture.previous.scope)
						if err != nil {
							return err
						}
						limits.DeviceBrokerBudget = &budget
					}
					policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
					sender, recipient := strings.Repeat("1", 64), strings.Repeat("2", 64)
					for _, grant := range []relaypolicy.GrantRequest{
						{ID: "mailbox-sender", ProfileID: sender, Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Hour)},
						{ID: "mailbox-recipient", ProfileID: recipient, Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Hour)},
					} {
						if err := relaypolicy.IssueGrant(ctx, tx, fixture.now, policy, grant); err != nil {
							return err
						}
					}
					record, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, fixture.previous.scope, fixture.now,
						limits,
						relaypolicy.DeviceEnvelope{DeviceEnvelopeAddress: relaypolicy.DeviceEnvelopeAddress{
							DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: sender,
								SenderDeviceID: strings.Repeat("3", 64), EnvelopeID: strings.Repeat("4", 64)},
							RecipientID: recipient, RecipientDeviceID: strings.Repeat("5", 64)},
							SenderGrantID: "mailbox-sender", RecipientGrantID: "mailbox-recipient",
							ExpiresAt: fixture.now.Add(time.Minute), Ciphertext: []byte("fixture-only ciphertext")})
					if err != nil {
						return err
					}
					if _, err := tx.ExecContext(ctx, "UPDATE relay_device_mailbox SET broker_sequence = 41"); err != nil {
						return err
					}
					record.Sequence = 41
					if err := relaypolicy.AcknowledgeDeviceEnvelope(ctx, tx, fixture.previous.scope, record, record.CiphertextDigest); err != nil {
						return err
					}
					_, err = tx.ExecContext(ctx, `
						INSERT INTO relay_device_mailbox_released
						 (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
						SELECT relay_id, generation_id, sender_id, sender_device_id, envelope_id
						FROM relay_device_mailbox_ack`)
					return err
				}
				head, err := fixture.previous.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
				if err != nil {
					t.Fatal(err)
				}
				if err := fixture.previous.commitPrepared(ctx, genesis, head, mutation); err != nil {
					t.Fatal(err)
				}
				if schema == "pre-broker-budget" {
					expectRelayResetMailboxBrokerRows(t, fixture, 0, 0)
					if _, err := fixture.store.db.ExecContext(ctx, `DROP TABLE relay_device_mailbox_broker_slots;
						DROP TABLE relay_device_mailbox_broker_budget`); err != nil {
						t.Fatal(err)
					}
				} else {
					expectRelayResetMailboxBrokerRows(t, fixture, 1, 1)
				}
			}
			if schema == "case-variant" {
				for _, sql := range []string{
					"ALTER TABLE relay_device_mailbox RENAME TO legacy_mailbox",
					"ALTER TABLE legacy_mailbox RENAME TO RELAY_DEVICE_MAILBOX",
				} {
					if _, err := fixture.store.db.ExecContext(ctx, sql); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := fixture.store.db.ExecContext(ctx, relayClosureControlSchema); err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.store.db.ExecContext(ctx, `INSERT INTO main.relay_closure_control
				(relay_id,generation_id,sender_id,sender_device_id,recipient_id,recipient_device_id,consent_digest,ticket,
				 sender_grant_id,recipient_grant_id,expires_at_ms,ciphertext,ciphertext_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				fixture.previous.scope.RelayID, fixture.previous.scope.GenerationID, strings.Repeat("1", 64), strings.Repeat("2", 64),
				strings.Repeat("3", 64), strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64),
				"grant-1", "grant-2", fixture.now.Add(time.Minute).UnixMilli(), []byte{1, 2}, strings.Repeat("7", 64)); err != nil {
				t.Fatal(err)
			}
			if err := fixture.successor.resetGeneration(ctx, fixture.previous.scope, fixture.approved); err != nil {
				t.Fatal(err)
			}
			expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.successor, fixture.approved, nil)
			expectRelayResetMailboxBrokerRows(t, fixture, 0, 0)
			var rows int
			if err := fixture.store.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM relay_device_mailbox) + (SELECT count(*) FROM relay_device_mailbox_ack) + (SELECT count(*) FROM relay_device_mailbox_released)").Scan(&rows); err != nil || rows != 0 {
				t.Fatalf("reset retained old mailbox state: %d, %v", rows, err)
			}
			if err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_closure_control`).Scan(&rows); err != nil || rows != 0 {
				t.Fatalf("reset retained closure control ticket: %d, %v", rows, err)
			}
			tx := fixture.tx(t)
			defer tx.Rollback()
			member, err := fixture.store.sessionIdentity(ctx, tx, community.Token)
			if err != nil || member.ProfileID != community.Access.ProfileID || member.SessionID != community.Access.SessionID {
				t.Fatalf("mailbox reset changed the Community session: %v", err)
			}
		})
	}
}

func TestRelayResetRejectsForeignMailboxBrokerScope(t *testing.T) {
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	old := fixture.seedOldAuthority(t, strings.Repeat("c", 64))
	old = seedResetTestMailboxBrokerSlot(t, fixture, old)
	foreign := fixture.previous.scope
	foreign.GenerationID = strings.Repeat("3", 64)
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := writeResetTestMailboxBrokerSlot(t.Context(), tx, foreign); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := fixture.successor.resetGeneration(t.Context(), fixture.previous.scope, fixture.approved); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("reset with foreign mailbox broker metadata = %v", err)
	}
	expectRelayResetMailboxBrokerRows(t, fixture, 2, 2)
	expectRelayResetMetadata(t, fixture, true)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.previous, old, nil)
}
