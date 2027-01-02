//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type protectedRelayEnrollmentTestFixture struct {
	runtime              *protectedRuntime
	gate                 *relayAuthorityGate
	host                 *standaloneConsentFixtureHost
	communityKey         testMemberSigner
	member               protectedSessionReceipt
	scope                relaypolicy.FriendCodeScope
	initial              relayHostAuthorityHead
	clock                time.Time
	advance              time.Duration
	transitions          int
	openCommunitySession func() protectedSessionReceipt
}

func newProtectedRelayEnrollmentTestFixture(t *testing.T) *protectedRelayEnrollmentTestFixture {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "standalone.sqlite")
	if err := initializeProtectedStandalone(path); err != nil {
		t.Fatal(err)
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := &membershipStore{db: db, now: time.Now}
	communityKey := newTestMemberSigner(1)
	_, fingerprint, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	owner := protectedSelfhostOwner{ProfileKey: hex.EncodeToString(communityKey.root.Public().(ed25519.PublicKey)),
		DeviceKey: hex.EncodeToString(communityKey.device.Public().(ed25519.PublicKey)), AgreementKey: testRecipientKey(t, 13),
		Nickname: "Enrollment owner", DeviceLabel: "Enrollment device"}
	bootstrap, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = bootstrap.activateWithReceipt(ctx, store, signProtectedSelfhostFixture(t, bootstrap.offer, fingerprint, owner.AgreementKey, communityKey),
		func(tx *sql.Tx, ready protectedSelfhostReady) error {
			receipt, err := json.Marshal(ready)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE main.protected_standalone_bootstrap SET receipt=? WHERE id=1`, receipt)
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	_, ready, err := readProtectedStandaloneStatus(ctx, db)
	if err != nil || ready == nil {
		t.Fatalf("standalone receipt failed startup verification: %v", err)
	}
	store.protectedBinding = ready.Binding
	runtime := &protectedRuntime{store: store, serverID: ready.ServerID, cutoverDigest: ready.CutoverDigest,
		anchorDigest: ready.AnchorDigest, challenges: make(map[string]int64)}
	fixture := &protectedRelayEnrollmentTestFixture{runtime: runtime, communityKey: communityKey,
		clock: runtime.store.now().Truncate(time.Millisecond), advance: time.Millisecond}
	runtime.store.now = func() time.Time { return fixture.clock }
	openCommunitySession := func() protectedSessionReceipt {
		t.Helper()
		challenge, err := runtime.issueSessionChallenge()
		if err != nil {
			t.Fatal(err)
		}
		device := publicKeyID(communityKey.device.Public().(ed25519.PublicKey))
		frame, err := signatureFrame("pawtalk-protected-session-v1", challenge.ServerID, challenge.CutoverDigest,
			challenge.Binding, challenge.Nonce, device)
		if err != nil {
			t.Fatal(err)
		}
		member, err := runtime.openSession(ctx, protectedSessionRequest{
			DeviceID: device, Nonce: challenge.Nonce, Signature: b64.EncodeToString(ed25519.Sign(communityKey.device, frame)),
		})
		if err != nil {
			t.Fatal(err)
		}
		return member
	}
	member := openCommunitySession()
	binding, _, secret, _ := relayHostObservationFixture()
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	base := &relaySessionTestFixture{store: runtime.store, scope: scope}
	tx := base.tx(t)
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	authority := startupRelayAuthority(runtime.store, binding)
	initial := testRelayAuthorityGenesis(t, base, authority)
	host := &standaloneConsentFixtureHost{t: t, secret: secret, confirmed: initial}
	clockSource := func() time.Time { return fixture.clock }
	sessions, err := newManagedRelaySessionRuntime(runtime.store, binding,
		relaySessionLimits{MaxPending: 2, MaxActive: 2, ChallengeTTL: time.Second, SessionTTL: 10 * time.Second}, clockSource,
		func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
			return relaySessionAuthority{}, errRelaySessionDenied
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sessions.stop)
	gate := &relayAuthorityGate{authority: authority, runtime: sessions, project: binding.Project, secret: secret,
		clock: clockSource, observe: host.observe,
		transition: func(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			reply, err := host.transition(ctx, request)
			if err == nil {
				fixture.transitions++
				if request.Action == relayHostPrepare && fixture.advance != 0 {
					fixture.clock = fixture.clock.Add(fixture.advance)
				}
			}
			return reply, err
		},
	}
	fixture.gate, fixture.host, fixture.member, fixture.scope, fixture.initial = gate, host, member, scope, initial
	fixture.openCommunitySession = openCommunitySession
	return fixture
}

func TestProtectedHostRelayEnrollmentChecksRosterAndLiveCommunityAuthority(t *testing.T) {
	ctx := t.Context()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	runtime, gate, host := fixture.runtime, fixture.gate, fixture.host
	gate.operations = newRelayOperations(fixture.clock)
	communityKey, member, scope := fixture.communityKey, fixture.member, fixture.scope
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2})
	friends := newTestMemberSigner(65)
	sibling := newTestMemberSigner(68).device
	siblingID := publicKeyID(sibling.Public().(ed25519.PublicKey))
	genesis := signTestRelayRoster(t, friends.root, friends.device, verifiedRelayRoster{}, fixture.clock, sibling)
	first := verifiedTestRelayRoster(t, genesis)
	makeIntent := func(proof relayRosterProof, nonce string) relayEnrollmentIntent {
		t.Helper()
		pinned := verifiedTestRelayRoster(t, proof)
		return relayEnrollmentIntent{CommunityAPI: 3, ServerID: runtime.serverID, CutoverDigest: runtime.cutoverDigest,
			CommunityProfileID: member.ProfileID, CommunityDeviceID: member.DeviceID, CommunitySessionID: member.SessionID,
			RelayAudience: scope.RelayID, RelayGeneration: scope.GenerationID, FriendsProfileID: pinned.profileID,
			FriendsDeviceID: proof.Approval.WriterDevice, FriendsRosterHead: pinned.head, Nonce: strings.Repeat(nonce, 64),
			ExpiresAt: fixture.clock.Add(time.Minute).UnixMilli(), GrantExpiresAt: fixture.clock.Add(time.Hour).UnixMilli()}
	}
	enroll := func(intent, issuedIntent relayEnrollmentIntent, token string, proof relayRosterProof, friendsKey ed25519.PrivateKey) (relayProtectedEnrollmentGrant, error) {
		t.Helper()
		frame, err := intent.frame()
		if err != nil {
			t.Fatal(err)
		}
		return gate.enrollProtectedCommunityRelay(ctx, intent, token,
			b64.EncodeToString(ed25519.Sign(communityKey.device, frame)), b64.EncodeToString(ed25519.Sign(friendsKey, frame)), proof,
			func(_ context.Context, _ membershipIdentityQuery, candidate relayEnrollmentIntent, now time.Time) (relayEnrollmentAuthority, error) {
				if candidate != issuedIntent || now.UnixMilli() >= issuedIntent.ExpiresAt {
					return relayEnrollmentAuthority{}, errRelayEnrollmentDenied
				}
				return relayEnrollmentAuthority{Generation: scope.GenerationID, Policy: policy}, nil
			})
	}
	deny := func(intent, issued relayEnrollmentIntent, token string, proof relayRosterProof, signer ed25519.PrivateKey, want error) {
		t.Helper()
		if grant, err := enroll(intent, issued, token, proof, signer); grant != (relayProtectedEnrollmentGrant{}) || !errors.Is(err, want) {
			t.Fatalf("enrollment did not fail closed: grant=%+v error=%v want=%v", grant, err, want)
		}
	}
	intent := makeIntent(genesis, "1")
	deny(intent, intent, member.Token, genesis, newTestMemberSigner(67).device, errRelayEnrollmentDenied)
	unpublishedSibling := makeIntent(genesis, "e")
	unpublishedSibling.FriendsDeviceID = siblingID
	deny(unpublishedSibling, unpublishedSibling, member.Token, genesis, sibling, errRelayEnrollmentDenied)
	unissued := intent
	unissued.Nonce = strings.Repeat("2", 64)
	deny(unissued, intent, member.Token, genesis, friends.device, errRelayEnrollmentDenied)
	wrongCutover := intent
	wrongCutover.CutoverDigest = strings.Repeat("6", 64)
	deny(wrongCutover, wrongCutover, member.Token, genesis, friends.device, errRelayEnrollmentDenied)
	wrongRelay := intent
	wrongRelay.RelayGeneration = strings.Repeat("7", 64)
	deny(wrongRelay, wrongRelay, member.Token, genesis, friends.device, errRelayEnrollmentDenied)
	otherSession := fixture.openCommunitySession()
	deny(intent, intent, otherSession.Token, genesis, friends.device, errRelayEnrollmentDenied)
	successor := signTestRelayRoster(t, friends.root, friends.device, first, fixture.clock, sibling)
	newIntent := makeIntent(successor, "3")
	deny(newIntent, newIntent, member.Token, successor, friends.device, errRelayEnrollmentDenied)
	if fixture.transitions != 0 {
		t.Fatal("denied enrollment reached Manager prepare")
	}
	pressure := &relayPressureState{maxSampleAge: time.Minute}
	gate.resourcePressure = pressure
	deny(intent, intent, member.Token, genesis, friends.device, errRelayResourcePressure)
	if fixture.transitions != 0 || gate.runtime.authorityUncertain {
		t.Fatal("resource pressure changed Host authority")
	}
	now := fixture.clock
	pressure.lastAllowed.Store(&now)
	community := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	lifecycle := newManagedRelayLifecycleHTTP(community)
	lifecycle.mu.Lock()
	lifecycle.active = &relayLifecycleInstance{handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), drained: make(chan struct{}), released: make(chan struct{})}
	lifecycle.managedClosed = false
	lifecycle.managedAction = "OPEN"
	lifecycle.mu.Unlock()
	gate.closeCapacityAdmission = lifecycle.closeManagedAdmissionForAuthorityTransition
	grant, err := enroll(intent, intent, member.Token, genesis, friends.device)
	if err != nil || grant.GrantID != "member-enrollment-"+intent.Nonce || grant.ExpiresAtMS != intent.GrantExpiresAt || grant.Reused || fixture.transitions != 2 {
		t.Fatalf("accepted genesis enrollment: grant=%+v transitions=%d error=%v", grant, fixture.transitions, err)
	}
	// The Host commit has completed, but the managed capacity driver has not
	// polled its successor yet. The old OPEN must already be unavailable.
	for _, tc := range []struct {
		path string
		want int
	}{{relayCapabilityPath, http.StatusServiceUnavailable}, {"/api/config", http.StatusNoContent}} {
		response := httptest.NewRecorder()
		lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if response.Code != tc.want {
			t.Fatalf("post-commit pre-poll route %s returned %d, want %d", tc.path, response.Code, tc.want)
		}
	}
	if _, err := loadRelayRoster(ctx, runtime.store.db, scope, first.profileID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("grant admission published a roster outside the separate writer protocol: %v", err)
	}
	wantRecovered := grant
	wantRecovered.Reused = true
	pressure.lastAllowed.Store(nil)
	if recovered, err := enroll(intent, intent, member.Token, genesis, friends.device); recovered != wantRecovered || err != nil || fixture.transitions != 2 {
		t.Fatalf("exact retry did not recover the committed grant: %+v, %v", recovered, err)
	}
	snapshot, ok := gate.operations.snapshot(gate.clock, relayRuntimeStatus{ObservedAtMS: fixture.clock.UnixMilli()})
	if !ok || len(snapshot.Windows) != 1 || snapshot.Windows[0].Counts["grantIssued"] != 1 {
		t.Fatalf("diagnostics counted planned or reused grants: %+v", snapshot)
	}
	gate.resourcePressure = nil
	fixture.clock = time.UnixMilli(intent.ExpiresAt)
	deny(intent, intent, member.Token, genesis, friends.device, errRelayEnrollmentDenied)
	fresh := makeIntent(genesis, "9")
	fresh.CommunitySessionID = otherSession.SessionID
	if recovered, err := enroll(fresh, fresh, otherSession.Token, genesis, friends.device); recovered != wantRecovered || err != nil || fixture.transitions != 2 {
		t.Fatalf("fresh intent after lost response issued a new grant or lost the existing one: %+v, %v", recovered, err)
	}
	shorter := makeIntent(genesis, "d")
	shorter.GrantExpiresAt = fixture.clock.Add(time.Minute).UnixMilli()
	deny(shorter, shorter, member.Token, genesis, friends.device, errRelayEnrollmentDenied)
	otherFriends := newTestMemberSigner(66)
	otherProof := signTestRelayRoster(t, otherFriends.root, otherFriends.device, verifiedRelayRoster{}, fixture.clock)
	otherIntent := makeIntent(otherProof, "4")
	deny(otherIntent, otherIntent, member.Token, otherProof, otherFriends.device, relaypolicy.ErrCommunityProfileBound)
	confirmed := host.confirmed
	host.confirmed = fixture.initial
	deny(fresh, fresh, otherSession.Token, genesis, friends.device, errRelayHostObservationDenied)
	host.confirmed = confirmed
	observe := func(proof relayRosterProof, operation string, want relayRosterDecision) {
		t.Helper()
		_, err := gate.change(ctx, strings.Repeat(operation, 64), func(ctx context.Context, tx *sql.Tx) error {
			decision, err := observeRelayRoster(ctx, tx, scope, first.profileID, fixture.clock, 15*time.Minute, 4, proof,
				func(ctx context.Context, query membershipIdentityQuery, _ relaypolicy.FriendCodeScope, profile string, at time.Time) error {
					_, err := relaypolicy.ActiveGrantExpiry(ctx, query, at.UnixMilli(), profile, grant.GrantID)
					return err
				})
			if err == nil && decision != want {
				t.Fatalf("observe = %s; want %s", decision, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	observe(genesis, "a", relayRosterAccepted)
	observe(successor, "b", relayRosterAccepted)
	stale := makeIntent(genesis, "5")
	deny(stale, stale, member.Token, genesis, friends.device, errRelayEnrollmentDenied)
	newIntent = makeIntent(successor, "7")
	if current, err := enroll(newIntent, newIntent, member.Token, successor, friends.device); err != nil || current != wantRecovered {
		t.Fatalf("exact current persisted head rejected: %+v, %v", current, err)
	}
	stale.FriendsDeviceID = siblingID
	deny(stale, stale, member.Token, genesis, sibling, errRelayEnrollmentDenied)
	currentSibling := makeIntent(successor, "e")
	currentSibling.FriendsDeviceID = siblingID
	deny(currentSibling, currentSibling, member.Token, successor, friends.device, errRelayEnrollmentDenied)
	transitions := fixture.transitions
	if current, err := enroll(currentSibling, currentSibling, member.Token, successor, sibling); err != nil ||
		current != wantRecovered || fixture.transitions != transitions {
		t.Fatalf("current linked device did not reuse the exact membership grant: %+v, %v", current, err)
	}
	if err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `PRAGMA defer_foreign_keys=ON`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM main.relay_session_rosters WHERE relay_id=? AND generation_id=? AND profile_id=?`,
			scope.RelayID, scope.GenerationID, first.profileID); err != nil {
			return err
		}
		return verifyRelayEnrollmentRosterContinuity(ctx, tx, scope, first, intent.FriendsDeviceID)
	}); !errors.Is(err, errRelayEnrollmentDenied) {
		t.Fatalf("older signed genesis was admitted with surviving history and a missing current head: %v", err)
	}
	revokedAt := fixture.clock
	if _, err := gate.change(ctx, strings.Repeat("c", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, revokedAt, relaypolicy.Revocation{GrantID: grant.GrantID})
	}); err != nil {
		t.Fatal(err)
	}
	currentSibling = makeIntent(successor, "f")
	currentSibling.FriendsDeviceID = siblingID
	transitions = fixture.transitions
	siblingGrant, err := enroll(currentSibling, currentSibling, member.Token, successor, sibling)
	if err != nil || siblingGrant.GrantID != "member-enrollment-"+currentSibling.Nonce ||
		siblingGrant.ExpiresAtMS != currentSibling.GrantExpiresAt || siblingGrant.Reused || fixture.transitions != transitions+2 {
		t.Fatalf("linked device failed fresh admission against published head: %+v, %v", siblingGrant, err)
	}
	if _, err := gate.change(ctx, strings.Repeat("f", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, revokedAt, relaypolicy.Revocation{GrantID: siblingGrant.GrantID})
	}); err != nil {
		t.Fatal(err)
	}
	late := makeIntent(successor, "8")
	late.ExpiresAt = fixture.clock.Add(time.Second).UnixMilli()
	fixture.advance = time.Second
	deny(late, late, member.Token, successor, friends.device, errRelayEnrollmentDenied)
	if !gate.runtime.authorityUncertain {
		t.Fatal("failed commit after durable Manager preparation did not close Relay")
	}
	var records int
	if err := runtime.store.db.QueryRowContext(ctx, `SELECT count(*) FROM relay_admission_grants WHERE grant_id=?`,
		"member-enrollment-"+late.Nonce).Scan(&records); err != nil || records != 0 {
		t.Fatalf("expired enrollment crossed the writer boundary: rows=%d, error=%v", records, err)
	}
}
