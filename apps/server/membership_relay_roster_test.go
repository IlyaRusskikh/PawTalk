package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func newRelayRosterTestFixture(t *testing.T, scopes ...relaypolicy.FriendCodeScope) *relaySessionTestFixture {
	t.Helper()
	fixture := newRelaySessionTestFixture(t, scopes...)
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.EnsureSchema(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func signTestRelayRoster(t *testing.T, root, writer ed25519.PrivateKey, after verifiedRelayRoster,
	now time.Time, devices ...ed25519.PrivateKey,
) relayRosterProof {
	t.Helper()
	writerKey := writer.Public().(ed25519.PublicKey)
	proof := relayRosterProof{Version: 2, Root: b64.EncodeToString(root.Public().(ed25519.PublicKey)),
		Approval: relayRosterApproval{WriterDevice: publicKeyID(writerKey), WriterKey: b64.EncodeToString(writerKey),
			AfterRevision: after.proof.Record.Revision, AfterDigest: after.head, FormerAuthority: after.authority,
			ValidUntilMS: now.Add(time.Hour).UnixMilli()},
		Record: relayRosterRecord{Revision: after.proof.Record.Revision + 1, Predecessor: after.head,
			ExpiresMS: now.Add(10 * time.Minute).UnixMilli()}}
	for _, device := range append(devices, writer) {
		key := device.Public().(ed25519.PublicKey)
		proof.Record.Devices = append(proof.Record.Devices, relayRosterDevice{DeviceID: publicKeyID(key), DeviceKey: b64.EncodeToString(key)})
	}
	slices.SortFunc(proof.Record.Devices, func(left, right relayRosterDevice) int { return strings.Compare(left.DeviceID, right.DeviceID) })
	frame, err := proof.approvalFrame()
	if err != nil {
		t.Fatal(err)
	}
	proof.Approval.Signature = b64.EncodeToString(ed25519.Sign(root, frame))
	return signTestRelayRosterRecord(t, proof, writer)
}

func signTestRelayRosterRecord(t *testing.T, proof relayRosterProof, writer ed25519.PrivateKey) relayRosterProof {
	t.Helper()
	frame, err := proof.approvalFrame()
	if err != nil {
		t.Fatal(err)
	}
	root, err := decodeFixed(proof.Root, ed25519.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := signedRelayRosterDigest(root, frame, proof.Approval.Signature)
	if err != nil {
		t.Fatal(err)
	}
	frame, err = proof.recordFrame(authority)
	if err != nil {
		t.Fatal(err)
	}
	proof.Record.Signature = b64.EncodeToString(ed25519.Sign(writer, frame))
	return proof
}

func verifiedTestRelayRoster(t *testing.T, proof relayRosterProof) verifiedRelayRoster {
	t.Helper()
	verified, err := verifyRelayRoster(proof)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func observeTestRelayRoster(t *testing.T, fixture *relaySessionTestFixture, profile string, proof relayRosterProof,
	want relayRosterDecision, wantErr error,
) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	got, err := observeRelayRoster(t.Context(), tx, fixture.scope, profile, fixture.now, 15*time.Minute, 4, proof,
		func(ctx context.Context, query membershipIdentityQuery, scope relaypolicy.FriendCodeScope, observedProfile string, now time.Time) error {
			if query != tx || scope != fixture.scope || observedProfile != profile || !now.Equal(fixture.now) {
				return errRelayRosterDenied
			}
			var available int
			return query.QueryRowContext(ctx, "SELECT 1").Scan(&available)
		})
	if got != want || !errors.Is(err, wantErr) {
		t.Fatalf("observe roster = (%q, %v), want (%q, %v)", got, err, want, wantErr)
	}
	if err == nil {
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRelayRosterConsecutiveUpdatesAndWriterTransfer(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	root, writer, nextWriter := newTestMemberSigner(20).root, fixture.key, newTestMemberSigner(21).device
	initial := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, fixture.now, nextWriter)
	genesis := verifiedTestRelayRoster(t, initial)
	profile := genesis.profileID
	tx := fixture.tx(t)
	deny := errors.New("fixture denies roster observation")
	decision, err := observeRelayRoster(t.Context(), tx, fixture.scope, profile, fixture.now, 15*time.Minute, 4, initial,
		func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
			return deny
		})
	if decision != "" || !errors.Is(err, deny) {
		_ = tx.Rollback()
		t.Fatalf("unauthorized observation = (%q, %v)", decision, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var storedProfiles int
	if err := fixture.store.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM relay_session_rosters").Scan(&storedProfiles); err != nil || storedProfiles != 0 {
		t.Fatalf("unauthorized observation wrote %d rows, %v", storedProfiles, err)
	}

	gap := initial
	gap.Record.Revision, gap.Record.Predecessor = 3, genesis.head
	gap = signTestRelayRosterRecord(t, gap, writer)
	observeTestRelayRoster(t, fixture, profile, gap, "", errRelayRosterDenied)
	observeTestRelayRoster(t, fixture, profile, initial, relayRosterAccepted, nil)
	observeTestRelayRoster(t, fixture, profile, initial, relayRosterUnchanged, nil)
	observeTestRelayRoster(t, fixture, profile, gap, "", errRelayRosterDenied)

	second := initial
	second.Record.Revision, second.Record.Predecessor = 2, genesis.head
	second = signTestRelayRosterRecord(t, second, writer)
	observeTestRelayRoster(t, fixture, profile, second, relayRosterAccepted, nil)
	current := verifiedTestRelayRoster(t, second)
	observeTestRelayRoster(t, fixture, profile, initial, "", errRelayRosterDenied)

	unauthorized := signTestRelayRoster(t, root, nextWriter, verifiedRelayRoster{}, fixture.now)
	unauthorized.Record.Revision, unauthorized.Record.Predecessor = 3, current.head
	unauthorized = signTestRelayRosterRecord(t, unauthorized, nextWriter)
	observeTestRelayRoster(t, fixture, profile, unauthorized, "", errRelayRosterDenied)
	transfer := signTestRelayRoster(t, root, nextWriter, current, fixture.now)
	wrongRoot := signTestRelayRoster(t, newTestMemberSigner(22).root, nextWriter, current, fixture.now)
	observeTestRelayRoster(t, fixture, profile, wrongRoot, "", errRelayRosterDenied)
	wrongWriterSignature := signTestRelayRosterRecord(t, transfer, writer)
	observeTestRelayRoster(t, fixture, profile, wrongWriterSignature, "", errRelayRosterDenied)
	wrongDeviceKey := transfer
	wrongDeviceKey.Record.Devices = slices.Clone(transfer.Record.Devices)
	wrongDeviceKey.Record.Devices[0].DeviceKey = b64.EncodeToString(writer.Public().(ed25519.PublicKey))
	wrongDeviceKey = signTestRelayRosterRecord(t, wrongDeviceKey, nextWriter)
	observeTestRelayRoster(t, fixture, profile, wrongDeviceKey, "", errRelayRosterDenied)
	observeTestRelayRoster(t, fixture, profile, transfer, relayRosterAccepted, nil)
	stored, err := loadRelayRoster(t.Context(), fixture.store.db, fixture.scope, profile)
	want := verifiedTestRelayRoster(t, transfer)
	if err != nil || stored.head != want.head || stored.beforeAuthority != current.authority || stored.quarantined {
		t.Fatalf("stored writer transfer wrong or unavailable: %v", err)
	}
}

func TestRelayRosterExpiredConflictRemainsQuarantined(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*relayRosterProof)
	}{
		{"same revision", func(*relayRosterProof) {}},
		{"adjacent wrong predecessor", func(proof *relayRosterProof) {
			proof.Record.Revision = 2
			proof.Record.Predecessor = strings.Repeat("8", 64)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRelayRosterTestFixture(t)
			root, writer := newTestMemberSigner(20).root, fixture.key
			initial := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, fixture.now)
			genesis := verifiedTestRelayRoster(t, initial)
			observeTestRelayRoster(t, fixture, genesis.profileID, initial, relayRosterAccepted, nil)
			fork := initial
			tc.change(&fork)
			fork.Record.ExpiresMS = fixture.now.Add(-time.Millisecond).UnixMilli()
			fork = signTestRelayRosterRecord(t, fork, writer)
			observeTestRelayRoster(t, fixture, genesis.profileID, fork, relayRosterQuarantined, nil)
			stored, err := loadRelayRoster(t.Context(), fixture.store.db, fixture.scope, genesis.profileID)
			if err != nil || !stored.quarantined || stored.head != genesis.head {
				t.Fatalf("quarantine not committed without replacing the known head: %v", err)
			}
			legitimate := signTestRelayRoster(t, root, newTestMemberSigner(21).device, genesis, fixture.now)
			observeTestRelayRoster(t, fixture, genesis.profileID, legitimate, relayRosterQuarantined, nil)
			observeTestRelayRoster(t, fixture, genesis.profileID, initial, relayRosterQuarantined, nil)
		})
	}
}

func issueRelayRosterTestGrant(t *testing.T, fixture *relaySessionTestFixture, id, profile string) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.IssueGrant(t.Context(), tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
		relaypolicy.GrantRequest{ID: id, ProfileID: profile, Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestRelayRosterSessionUsesCurrentWriterAndExactGrant(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	root, former, successor := newTestMemberSigner(20).root, fixture.key, newTestMemberSigner(21).device
	initial := signTestRelayRoster(t, root, former, verifiedRelayRoster{}, fixture.now, successor)
	genesis := verifiedTestRelayRoster(t, initial)
	observeTestRelayRoster(t, fixture, genesis.profileID, initial, relayRosterAccepted, nil)
	fixture.claim = relaySessionClaim{ProfileID: genesis.profileID, DeviceID: initial.Approval.WriterDevice, RosterHead: genesis.head, Scopes: relayRequestReceive}
	window := relayRosterSessionWindow{Scope: fixture.scope, Head: genesis.head,
		Allowed: relayRequestSubmit | relayRequestReceive, ExpiresMS: fixture.now.Add(time.Hour).UnixMilli()}
	runtime := fixture.runtime(t, relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery, _ relaypolicy.FriendCodeScope,
		_ relaySessionClaim, _ relayRequestScope, _ time.Time,
	) (relayRosterSessionWindow, error) {
		return window, nil
	}))
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	proof := signRelaySessionTestChallenge(t, challenge, former)
	finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, errRelayRosterDenied)
	issueRelayRosterTestGrant(t, fixture, "friend-grant", genesis.profileID)
	issueRelayRosterTestGrant(t, fixture, "other-grant", strings.Repeat("d", 64))
	window.GrantID = "other-grant"
	finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, errRelayRosterDenied)
	window.GrantID = "friend-grant"
	window.Allowed = relayRequestSubmit
	finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, errRelayRosterDenied)
	window.Allowed = relayRequestReceive
	window.Scope.GenerationID = strings.Repeat("7", 64)
	finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, errRelayRosterDenied)
	window.Scope = fixture.scope
	token := finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestReceive, nil)

	newProof := signTestRelayRoster(t, root, successor, genesis, fixture.now)
	newHead := verifiedTestRelayRoster(t, newProof)
	observeTestRelayRoster(t, fixture, genesis.profileID, newProof, relayRosterAccepted, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestReceive, errRelayRosterDenied)
	window.Head = newHead.head
	fixture.claim.RosterHead = newHead.head
	oldDevice := beginRelaySessionTestChallenge(t, runtime, fixture)
	finishRelaySessionTestChallenge(t, runtime, fixture, oldDevice, signRelaySessionTestChallenge(t, oldDevice, former), fixture.binding, errRelayRosterDenied)
	// The successor's key is used from a separate TLS connection.
	fixture.binding[0] ^= 1
	fixture.claim.DeviceID = newProof.Approval.WriterDevice
	newDevice := beginRelaySessionTestChallenge(t, runtime, fixture)
	const receive = relayRequestReceive
	newToken := finishRelaySessionTestChallenge(t, runtime, fixture, newDevice, signRelaySessionTestChallenge(t, newDevice, successor), fixture.binding, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, newToken, fixture.binding, receive, nil)

	issueRelayRosterTestGrant(t, fixture, "alternative-grant", genesis.profileID)
	tx := fixture.tx(t)
	defer tx.Rollback()
	if err := relaypolicy.Revoke(t.Context(), tx, fixture.now, relaypolicy.Revocation{GrantID: window.GrantID}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	resolveRelaySessionTestCredential(t, runtime, fixture, newToken, fixture.binding, receive, errRelayRosterDenied)
	// Even explicitly selecting the other live grant requires a new session.
	window.GrantID = "alternative-grant"
	resolveRelaySessionTestCredential(t, runtime, fixture, newToken, fixture.binding, receive, errRelaySessionDenied)
}
