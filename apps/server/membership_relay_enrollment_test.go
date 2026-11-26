package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestCommunityRelayEnrollmentCommitsOneAuthorizedGrant(t *testing.T) {
	ctx := t.Context()
	store := testMembershipStore(t)
	signer := newTestMemberSigner(2)
	bootstrapTestServer(t, store, newTestMemberSigner(1))
	activateTestMember(t, store, signer, "member")
	member := loginTestMember(t, store, signer)
	clock := store.now()
	store.now = func() time.Time { return clock }
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	friends := newTestMemberSigner(7).device
	friendsKey := friends.Public().(ed25519.PublicKey)
	intent := relayEnrollmentIntent{CommunityAPI: 2, CommunityProfileID: member.Access.ProfileID,
		CommunityDeviceID: member.Access.DeviceID, CommunitySessionID: member.Access.SessionID, RelayAudience: strings.Repeat("a", 64), RelayGeneration: strings.Repeat("1", 64),
		FriendsProfileID: strings.Repeat("b", 64), FriendsDeviceID: publicKeyID(friendsKey),
		FriendsRosterHead: strings.Repeat("c", 64), Nonce: strings.Repeat("d", 64),
		ExpiresAt: clock.Add(time.Minute).UnixMilli(), GrantExpiresAt: clock.Add(time.Hour).UnixMilli()}
	if err := store.db.QueryRowContext(ctx, "SELECT server_id FROM server_state WHERE id=1").Scan(&intent.ServerID); err != nil {
		t.Fatal(err)
	}
	frame, err := intent.frame()
	if err != nil {
		t.Fatal(err)
	}
	communityProof := b64.EncodeToString(ed25519.Sign(signer.device, frame))
	friendsProof := ed25519.Sign(friends, frame)
	verifyFriends := func(_ context.Context, _ membershipIdentityQuery, request relayEnrollmentIntent, payload []byte) error {
		if request.FriendsDeviceID != publicKeyID(friendsKey) || request.FriendsRosterHead != intent.FriendsRosterHead ||
			!ed25519.Verify(friendsKey, payload, friendsProof) {
			return errRelayEnrollmentDenied
		}
		return nil
	}
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2})
	authorize := func(_ context.Context, _ membershipIdentityQuery, request relayEnrollmentIntent, _ time.Time) (relayEnrollmentAuthority, error) {
		if request != intent {
			return relayEnrollmentAuthority{}, errRelayEnrollmentDenied
		}
		return relayEnrollmentAuthority{Generation: intent.RelayGeneration, Policy: policy}, nil
	}
	enroll := func(i relayEnrollmentIntent, proof string, verify verifyFriendsEnrollment) (string, error) {
		return store.enrollCommunityRelay(ctx, i, member.Token, proof, authorize, verify)
	}

	changed := intent
	changed.RelayAudience = strings.Repeat("e", 64)
	wrongAPI := intent
	wrongAPI.CommunityAPI, wrongAPI.CutoverDigest = 3, strings.Repeat("e", 64)
	// Sign a different relay audience to exercise independent Friends consent.
	changedFrame, err := changed.frame()
	if err != nil {
		t.Fatal(err)
	}
	changedFriendsProof := ed25519.Sign(friends, changedFrame)
	wrongFriends := func(_ context.Context, _ membershipIdentityQuery, _ relayEnrollmentIntent, payload []byte) error {
		if !ed25519.Verify(friendsKey, payload, changedFriendsProof) {
			return errRelayEnrollmentDenied
		}
		return nil
	}
	for _, tc := range []struct {
		name   string
		intent relayEnrollmentIntent
		proof  string
		verify verifyFriendsEnrollment
	}{
		{"bearer only", intent, "", verifyFriends},
		{"different relay audience", changed, communityProof, verifyFriends},
		{"modified API and cutover", wrongAPI, communityProof, verifyFriends},
		{"wrong Friends proof", intent, communityProof, wrongFriends},
		{"missing Friends verifier", intent, communityProof, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if id, err := enroll(tc.intent, tc.proof, tc.verify); id != "" || !errors.Is(err, errRelayEnrollmentDenied) {
				t.Fatalf("denial = %q, %v", id, err)
			}
		})
	}
	t.Run("two valid signatures cannot authorize an unissued audience", func(t *testing.T) {
		proof := b64.EncodeToString(ed25519.Sign(signer.device, changedFrame))
		if id, err := enroll(changed, proof, wrongFriends); id != "" || !errors.Is(err, errRelayEnrollmentDenied) {
			t.Fatalf("wrong audience = %q, %v", id, err)
		}
	})
	t.Run("expires while verifying consent", func(t *testing.T) {
		initialClock := clock
		defer func() { clock = initialClock }()
		verify := func(ctx context.Context, query membershipIdentityQuery, request relayEnrollmentIntent, payload []byte) error {
			clock = time.UnixMilli(request.ExpiresAt)
			return verifyFriends(ctx, query, request, payload)
		}
		if id, err := enroll(intent, communityProof, verify); id != "" || !errors.Is(err, errRelayEnrollmentDenied) {
			t.Fatalf("expiry = %q, %v", id, err)
		}
	})
	t.Run("expires while checking issuer policy", func(t *testing.T) {
		initialClock := clock
		defer func() { clock = initialClock }()
		authorizeSlow := func(ctx context.Context, query membershipIdentityQuery, request relayEnrollmentIntent, now time.Time) (relayEnrollmentAuthority, error) {
			clock = time.UnixMilli(request.ExpiresAt)
			return authorize(ctx, query, request, now)
		}
		id, err := store.enrollCommunityRelay(ctx, intent, member.Token, communityProof, authorizeSlow, verifyFriends)
		if id != "" || !errors.Is(err, errRelayEnrollmentDenied) {
			t.Fatalf("expiry in policy check = %q, %v", id, err)
		}
	})
	t.Run("new login cannot redeem former session consent", func(t *testing.T) {
		other := loginTestMember(t, store, signer)
		id, err := store.enrollCommunityRelay(ctx, intent, other.Token, communityProof, authorize, verifyFriends)
		if id != "" || !errors.Is(err, errRelayEnrollmentDenied) {
			t.Fatalf("different session = %q, %v", id, err)
		}
	})
	t.Run("session expires during device proof verification", func(t *testing.T) {
		initialClock := clock
		deadline := clock.Add(time.Second)
		if _, err := store.db.ExecContext(ctx, "UPDATE sessions SET expires_at=? WHERE session_id=?", deadline.UnixMilli(), member.Access.SessionID); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			clock = initialClock
			if _, err := store.db.ExecContext(ctx, "UPDATE sessions SET expires_at=? WHERE session_id=?", member.ExpiresAt, member.Access.SessionID); err != nil {
				t.Error(err)
			}
		})
		verify := func(ctx context.Context, query membershipIdentityQuery, request relayEnrollmentIntent, payload []byte) error {
			clock = deadline
			return verifyFriends(ctx, query, request, payload)
		}
		var denied *membershipError
		id, err := enroll(intent, communityProof, verify)
		if id != "" || !errors.As(err, &denied) || denied.Code != "INVALID_SESSION" {
			t.Fatalf("expired session = %q, %v", id, err)
		}
	})
	t.Run("legacy bearer cannot enroll when the writer is frozen", func(t *testing.T) {
		if _, err := store.db.ExecContext(ctx, "PRAGMA user_version="+strconv.Itoa(membershipMigrationSchemaVersion)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := store.db.ExecContext(ctx, "PRAGMA user_version="+strconv.Itoa(membershipSchemaVersion)); err != nil {
				t.Error(err)
			}
		})
		// The legacy data and bearer remain valid while the mode prevents writes.
		if _, err := store.sessionIdentity(ctx, store.db, member.Token); err != nil {
			t.Fatal(err)
		}
		if id, err := enroll(intent, communityProof, verifyFriends); id != "" || !errors.Is(err, errRelayEnrollmentDenied) {
			t.Fatalf("frozen legacy store = %q, %v", id, err)
		}
	})
	t.Run("admission rollback leaves nonce unused", func(t *testing.T) {
		limits := policy.Grants
		policy.Grants.StoredRecords = 1
		defer func() { policy.Grants = limits }()
		if id, err := enroll(intent, communityProof, verifyFriends); id != "" || !errors.Is(err, relaypolicy.ErrStoredGrantLimit) {
			t.Fatalf("admission = %q, %v", id, err)
		}
		var rows int
		if err := store.db.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM relay_admission_grants)+(SELECT COUNT(*) FROM relay_community_memberships)").Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("committed rows on denial = %d, %v", rows, err)
		}
	})

	type result struct {
		id  string
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			id, err := enroll(intent, communityProof, verifyFriends)
			results <- result{id, err}
		}()
	}
	var successful, replays int
	for range 2 {
		outcome := <-results
		switch {
		case outcome.id == "member-enrollment-"+intent.Nonce && outcome.err == nil:
			successful++
		case outcome.id == "" && errors.Is(outcome.err, relaypolicy.ErrGrantExists):
			replays++
		default:
			t.Fatalf("concurrent enrollment = %q, %v", outcome.id, outcome.err)
		}
	}
	if successful != 1 || replays != 1 {
		t.Fatalf("successful %d, replays %d", successful, replays)
	}
	if err := store.leave(ctx, member.Token, strings.Repeat("f", 32)); err != nil {
		t.Fatal(err)
	}
	if id, err := enroll(intent, communityProof, verifyFriends); id != "" || err == nil {
		t.Fatalf("enrollment after departure = %q, %v", id, err)
	}
	check, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Rollback()
	if tier, err := relaypolicy.TierAt(ctx, check, clock, intent.FriendsProfileID); err != nil || tier != relaypolicy.NoAccess {
		t.Fatalf("tier after departure = %v, %v", tier, err)
	}
}

// The Community runtime and its cutover are real. Friends authority and
// issuance are synthetic inputs until their production adapters qualify.
func checkProtectedCommunityRelayEnrollment(t *testing.T, runtime *protectedRuntime,
	communityKey ed25519.PrivateKey, member protectedSessionReceipt,
) {
	t.Helper()
	ctx := t.Context()
	now := runtime.store.now()
	friendsKey := newTestMemberSigner(7).device
	friendsPublic := friendsKey.Public().(ed25519.PublicKey)
	intent := relayEnrollmentIntent{CommunityAPI: 3, ServerID: runtime.serverID, CutoverDigest: runtime.cutoverDigest,
		CommunityProfileID: member.ProfileID, CommunityDeviceID: member.DeviceID, CommunitySessionID: member.SessionID,
		RelayAudience: strings.Repeat("a", 64), RelayGeneration: strings.Repeat("1", 64), FriendsProfileID: strings.Repeat("b", 64),
		FriendsDeviceID: publicKeyID(friendsPublic), FriendsRosterHead: strings.Repeat("c", 64),
		Nonce: strings.Repeat("d", 64), ExpiresAt: now.Add(time.Minute).UnixMilli(), GrantExpiresAt: now.Add(time.Hour).UnixMilli()}
	check := func(candidate relayEnrollmentIntent, wantSuccess bool) {
		t.Helper()
		frame, err := candidate.frame()
		if err != nil {
			t.Fatal(err)
		}
		friendsProof := ed25519.Sign(friendsKey, frame)
		authorize := func(_ context.Context, _ membershipIdentityQuery, request relayEnrollmentIntent, _ time.Time) (relayEnrollmentAuthority, error) {
			if request.RelayAudience != intent.RelayAudience || request.Nonce != intent.Nonce {
				return relayEnrollmentAuthority{}, errRelayEnrollmentDenied
			}
			return relayEnrollmentAuthority{Generation: intent.RelayGeneration, Policy: testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2})}, nil
		}
		verifyFriends := func(_ context.Context, _ membershipIdentityQuery, request relayEnrollmentIntent, payload []byte) error {
			if request.FriendsDeviceID != publicKeyID(friendsPublic) || !ed25519.Verify(friendsPublic, payload, friendsProof) {
				return errRelayEnrollmentDenied
			}
			return nil
		}
		id, err := runtime.store.enrollCommunityRelay(ctx, candidate, member.Token,
			b64.EncodeToString(ed25519.Sign(communityKey, frame)), authorize, verifyFriends)
		if wantSuccess && (id != "member-enrollment-"+intent.Nonce || err != nil) ||
			!wantSuccess && (id != "" || !errors.Is(err, errRelayEnrollmentDenied)) {
			t.Fatalf("cutover enrollment success=%v got %q, %v", wantSuccess, id, err)
		}
	}
	previousGeneration := intent
	previousGeneration.RelayGeneration = strings.Repeat("2", 64)
	check(previousGeneration, false)
	stale := intent
	stale.CutoverDigest = strings.Repeat("e", 64)
	check(stale, false)
	legacy := intent
	legacy.CommunityAPI, legacy.CutoverDigest = 2, ""
	check(legacy, false)
	check(intent, true)
}
