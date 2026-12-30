package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relaySessionTestFixture struct {
	store   *membershipStore
	now     time.Time
	key     ed25519.PrivateKey
	scope   relaypolicy.FriendCodeScope
	claim   relaySessionClaim
	grantID string
	binding [32]byte
	limits  relaySessionLimits
}

func newRelaySessionTestFixture(t *testing.T, scopes ...relaypolicy.FriendCodeScope) *relaySessionTestFixture {
	t.Helper()
	key := newTestMemberSigner(10).device
	store, err := openMembershipStore(filepath.Join(t.TempDir(), "membership.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.db.Close() })
	fixture := &relaySessionTestFixture{
		store: store, now: time.Unix(1_800_000_000, 0), key: key,
		scope: relaypolicy.FriendCodeScope{RelayID: strings.Repeat("1", 64), GenerationID: strings.Repeat("2", 64)},
		claim: relaySessionClaim{ProfileID: strings.Repeat("a", 64), DeviceID: publicKeyID(key.Public().(ed25519.PublicKey)),
			RosterHead: strings.Repeat("c", 64), Scopes: relayRequestSubmit},
		grantID: strings.Repeat("d", 64),
		binding: sha256.Sum256([]byte("synthetic connection binding")),
		limits:  relaySessionLimits{MaxPending: 4, MaxActive: 4, ChallengeTTL: 30 * time.Second, SessionTTL: 2 * time.Minute},
	}
	if len(scopes) == 1 {
		fixture.scope = scopes[0]
	}
	if _, err := fixture.store.db.ExecContext(t.Context(), `CREATE TABLE relay_session_test_authority (
		relay_id TEXT, generation_id TEXT, profile_id TEXT, device_id TEXT, roster_head TEXT,
		grant_id TEXT NOT NULL, device_key BLOB, allowed INTEGER, expires_ms INTEGER, enabled INTEGER) STRICT`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.db.ExecContext(t.Context(), "INSERT INTO relay_session_test_authority VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
		fixture.scope.RelayID, fixture.scope.GenerationID, fixture.claim.ProfileID, fixture.claim.DeviceID, fixture.claim.RosterHead,
		fixture.grantID, []byte(key.Public().(ed25519.PublicKey)), int(relayRequestSubmit|relayRequestReceive),
		fixture.now.Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (fixture *relaySessionTestFixture) authorize(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	claim relaySessionClaim, _ relayRequestScope, _ time.Time,
) (relaySessionAuthority, error) {
	var authority relaySessionAuthority
	var key []byte
	err := tx.QueryRowContext(ctx, `SELECT relay_id, generation_id, grant_id, device_key, allowed, expires_ms FROM relay_session_test_authority
		WHERE relay_id = ? AND generation_id = ? AND profile_id = ? AND device_id = ? AND roster_head = ? AND enabled = 1`,
		scope.RelayID, scope.GenerationID, claim.ProfileID, claim.DeviceID, claim.RosterHead).
		Scan(&authority.Scope.RelayID, &authority.Scope.GenerationID, &authority.GrantID, &key, &authority.Allowed, &authority.ExpiresMS)
	if errors.Is(err, sql.ErrNoRows) {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	if err != nil || len(key) != ed25519.PublicKeySize {
		return relaySessionAuthority{}, errors.Join(errRelaySessionDenied, err)
	}
	copy(authority.DeviceKey[:], key)
	return authority, nil
}

func (fixture *relaySessionTestFixture) runtime(t *testing.T, authorize authorizeRelaySession) *relaySessionRuntime {
	t.Helper()
	if authorize == nil {
		authorize = fixture.authorize
	}
	runtime, err := newRelaySessionRuntime(fixture.store, fixture.scope, fixture.limits, func() time.Time { return fixture.now }, authorize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.stop)
	return runtime
}

func (fixture *relaySessionTestFixture) tx(t *testing.T) *sql.Tx {
	t.Helper()
	tx, err := fixture.store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func signRelaySessionTestChallenge(t *testing.T, challenge relaySessionChallenge, key ed25519.PrivateKey) string {
	t.Helper()
	frame, err := challenge.frame()
	if err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(ed25519.Sign(key, frame))
}

func beginRelaySessionTestChallenge(t *testing.T, runtime *relaySessionRuntime, fixture *relaySessionTestFixture) relaySessionChallenge {
	t.Helper()
	challenge, err := runtime.begin(fixture.claim, fixture.binding)
	if err != nil {
		t.Fatal(err)
	}
	return challenge
}

func finishRelaySessionTestChallenge(t *testing.T, runtime *relaySessionRuntime, fixture *relaySessionTestFixture,
	challenge relaySessionChallenge, proof string, binding [32]byte, want error,
) string {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	token, err := runtime.finish(t.Context(), tx, challenge.Nonce, proof, binding)
	if !errors.Is(err, want) || (token == "") != (want != nil) {
		t.Fatalf("finish = %v, want %v", err, want)
	}
	return token
}

func resolveRelaySessionTestCredential(t *testing.T, runtime *relaySessionRuntime, fixture *relaySessionTestFixture,
	token string, binding [32]byte, scope relayRequestScope, want error,
) {
	t.Helper()
	tx := fixture.tx(t)
	defer tx.Rollback()
	claim, err := runtime.resolve(t.Context(), tx, token, binding, scope)
	wantClaim := fixture.claim
	wantClaim.Scopes = scope
	if want != nil {
		wantClaim = relaySessionClaim{}
	}
	if !errors.Is(err, want) || claim != wantClaim {
		t.Fatalf("resolve = (%+v, %v), want (%+v, %v)", claim, err, wantClaim, want)
	}
}

func TestRelayDeviceSessionProofAndDomainIsolation(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	runtime := fixture.runtime(t, nil)
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	if challenge.Scope != fixture.scope || challenge.RuntimeID == "" || challenge.Claim != fixture.claim ||
		challenge.binding != fixture.binding || challenge.ExpiresMS != fixture.now.Add(fixture.limits.ChallengeTTL).UnixMilli() {
		t.Fatal("challenge does not bind the expected principal, runtime and connection")
	}
	proof := signRelaySessionTestChallenge(t, challenge, fixture.key)
	wrongBinding := sha256.Sum256([]byte("other connection"))
	finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, wrongBinding, errRelaySessionDenied)
	finishRelaySessionTestChallenge(t, runtime, fixture, challenge, signRelaySessionTestChallenge(t, challenge, newTestMemberSigner(11).device), fixture.binding, errRelaySessionDenied)
	for _, mutate := range []func(*relaySessionChallenge){
		func(challenge *relaySessionChallenge) { challenge.Scope.RelayID = strings.Repeat("3", 64) },
		func(challenge *relaySessionChallenge) { challenge.Scope.GenerationID = strings.Repeat("3", 64) },
		func(challenge *relaySessionChallenge) { challenge.RuntimeID = strings.Repeat("3", 32) },
		func(challenge *relaySessionChallenge) { challenge.Claim.ProfileID = strings.Repeat("3", 64) },
		func(challenge *relaySessionChallenge) { challenge.Claim.DeviceID = strings.Repeat("3", 64) },
		func(challenge *relaySessionChallenge) { challenge.Claim.RosterHead = strings.Repeat("3", 64) },
		func(challenge *relaySessionChallenge) {
			challenge.Claim.Scopes = relayRequestSubmit | relayRequestReceive
		},
		func(challenge *relaySessionChallenge) { challenge.binding = wrongBinding },
	} {
		changed := challenge
		mutate(&changed)
		finishRelaySessionTestChallenge(t, runtime, fixture, challenge, signRelaySessionTestChallenge(t, changed, fixture.key), fixture.binding, errRelaySessionDenied)
	}
	otherRuntime := fixture.runtime(t, nil)
	finishRelaySessionTestChallenge(t, otherRuntime, fixture, challenge, proof, fixture.binding, errRelaySessionDenied)
	if len(runtime.active) != 0 || len(otherRuntime.active) != 0 {
		t.Fatal("rejected proofs created active sessions")
	}

	token := finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, nil)
	finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, errRelaySessionDenied)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, wrongBinding, relayRequestSubmit, errRelaySessionDenied)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestReceive, errRelaySessionDenied)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit|relayRequestReceive, errRelaySessionDenied)
	resolveRelaySessionTestCredential(t, otherRuntime, fixture, token, fixture.binding, relayRequestSubmit, errRelaySessionDenied)

	member := newTestMemberSigner(1)
	community := bootstrapTestServer(t, fixture.store, member)
	resolveRelaySessionTestCredential(t, runtime, fixture, community.Token, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
	tx := fixture.tx(t)
	defer tx.Rollback()
	if _, err := fixture.store.sessionIdentity(t.Context(), tx, token); err == nil {
		t.Fatal("Relay credential was accepted for Community membership")
	}
	if _, err := fixture.store.sessionIdentity(t.Context(), tx, community.Token); err != nil {
		t.Fatalf("valid Community session stopped working: %v", err)
	}
	var sessions int
	if err := tx.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM sessions").Scan(&sessions); err != nil || sessions != 1 {
		t.Fatalf("Community session count = %d, %v, want one", sessions, err)
	}
}

func TestRelayDeviceSessionLimitsResolvedScopeAndAuthorityLifetime(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	fixture.claim.Scopes = relayRequestSubmit | relayRequestReceive
	deadline := fixture.now.Add(time.Minute)
	if _, err := fixture.store.db.ExecContext(t.Context(), "UPDATE relay_session_test_authority SET expires_ms = ?", deadline.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	runtime := fixture.runtime(t, nil)
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	token := finishRelaySessionTestChallenge(t, runtime, fixture, challenge,
		signRelaySessionTestChallenge(t, challenge, fixture.key), fixture.binding, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestReceive, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit|relayRequestReceive, nil)
	fixture.now = deadline
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
	// Reissuing authority cannot extend a session minted under the former deadline.
	if _, err := fixture.store.db.ExecContext(t.Context(), "UPDATE relay_session_test_authority SET expires_ms = ?", deadline.Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
}

func TestRelayDeviceSessionResolvedAuthorizationUsesExactGrantAndFreshExpiry(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	fixture.claim.Scopes = relayRequestSubmit | relayRequestReceive
	runtime := fixture.runtime(t, nil)
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	token := finishRelaySessionTestChallenge(t, runtime, fixture, challenge,
		signRelaySessionTestChallenge(t, challenge, fixture.key), fixture.binding, nil)

	const requested = relayRequestReceive
	claim := fixture.claim
	claim.Scopes = requested
	want := relayResolvedSession{Claim: claim, GrantID: fixture.grantID, ExpiresMS: fixture.now.Add(fixture.limits.SessionTTL).UnixMilli()}
	check := func(want relayResolvedSession, wantErr error) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		got, err := runtime.resolveAuthorized(t.Context(), tx, token, fixture.binding, requested)
		if !errors.Is(err, wantErr) || got != want {
			t.Fatalf("resolveAuthorized = (%+v, %v), want (%+v, %v)", got, err, want, wantErr)
		}
	}
	check(want, nil)
	deadline := fixture.now.Add(15 * time.Second)
	if _, err := fixture.store.db.ExecContext(t.Context(), "UPDATE relay_session_test_authority SET expires_ms = ?", deadline.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	want.ExpiresMS = deadline.UnixMilli()
	check(want, nil)

	// The alternate grant authorizes the same operation and principal.
	if _, err := fixture.store.db.ExecContext(t.Context(), "UPDATE relay_session_test_authority SET grant_id = ?", strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	check(relayResolvedSession{}, errRelaySessionDenied)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, requested, errRelaySessionDenied)

	if _, err := fixture.store.db.ExecContext(t.Context(), "UPDATE relay_session_test_authority SET grant_id = ?", fixture.grantID); err != nil {
		t.Fatal(err)
	}
	fixture.now = deadline
	check(relayResolvedSession{}, errRelaySessionDenied)
}

func TestRelayDeviceSessionReleaseRetiresOnlyExactTLSBoundBearer(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	fixture.limits.MaxActive = 1
	runtime := fixture.runtime(t, nil)
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	token := finishRelaySessionTestChallenge(t, runtime, fixture, challenge,
		signRelaySessionTestChallenge(t, challenge, fixture.key), fixture.binding, nil)
	otherBinding := sha256.Sum256([]byte("other connection"))
	if runtime.releaseCredential(token, otherBinding) || runtime.releaseCredential("invalid", fixture.binding) {
		t.Fatal("foreign connection or malformed bearer retired a session")
	}
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, nil)
	if !runtime.releaseCredential(token, fixture.binding) || runtime.releaseCredential(token, fixture.binding) {
		t.Fatal("exact release must retire once")
	}
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
	second := beginRelaySessionTestChallenge(t, runtime, fixture)
	finishRelaySessionTestChallenge(t, runtime, fixture, second,
		signRelaySessionTestChallenge(t, second, fixture.key), fixture.binding, nil)
}

func TestRelayDeviceSessionRechecksCurrentAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		value        any
	}{
		{"key replaced", "device_key", []byte(newTestMemberSigner(11).device.Public().(ed25519.PublicKey))},
		{"roster changed", "roster_head", strings.Repeat("3", 64)},
		{"scope removed", "allowed", int(relayRequestReceive)},
		{"host revocation", "enabled", 0},
		{"generation changed", "generation_id", strings.Repeat("3", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRelaySessionTestFixture(t)
			runtime := fixture.runtime(t, nil)
			challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
			token := finishRelaySessionTestChallenge(t, runtime, fixture, challenge,
				signRelaySessionTestChallenge(t, challenge, fixture.key), fixture.binding, nil)
			pending := beginRelaySessionTestChallenge(t, runtime, fixture)
			if _, err := fixture.store.db.ExecContext(t.Context(), "UPDATE relay_session_test_authority SET "+tc.change+" = ?", tc.value); err != nil {
				t.Fatal(err)
			}
			resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
			finishRelaySessionTestChallenge(t, runtime, fixture, pending, signRelaySessionTestChallenge(t, pending, fixture.key), fixture.binding, errRelaySessionDenied)
			if len(runtime.active) != 1 {
				t.Fatalf("authority denial created another active entry: %d", len(runtime.active))
			}
		})
	}
}

func TestRelayDeviceSessionConcurrentChallengeRedeemedOnce(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, proceed := make(chan struct{}, 2), make(chan struct{})
	authorize := func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		claim relaySessionClaim, requested relayRequestScope, now time.Time,
	) (relaySessionAuthority, error) {
		authority, err := fixture.authorize(ctx, tx, scope, claim, requested, now)
		if err != nil {
			return relaySessionAuthority{}, err
		}
		entered <- struct{}{}
		select {
		case <-proceed:
			return authority, nil
		case <-ctx.Done():
			return relaySessionAuthority{}, ctx.Err()
		}
	}
	runtime := fixture.runtime(t, authorize)
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	proof := signRelaySessionTestChallenge(t, challenge, fixture.key)
	tx := fixture.tx(t)
	defer tx.Rollback()
	type outcome struct {
		issued bool
		err    error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			token, err := runtime.finish(ctx, tx, challenge.Nonce, proof, fixture.binding)
			results <- outcome{token != "", err}
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("both redemptions did not read the same SQLite authority snapshot")
		}
	}
	close(proceed)
	var issued, denied int
	for range 2 {
		select {
		case result := <-results:
			switch {
			case result.issued && result.err == nil:
				issued++
			case !result.issued && errors.Is(result.err, errRelaySessionDenied):
				denied++
			default:
				t.Fatalf("concurrent redemption = %+v", result)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if issued != 1 || denied != 1 || len(runtime.active) != 1 || len(runtime.pending) != 0 {
		t.Fatalf("redemptions = (%d issued, %d denied), active %d pending %d", issued, denied, len(runtime.active), len(runtime.pending))
	}
}

func TestRelayDeviceSessionCapacityExpiryAndStop(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	fixture.limits.MaxPending, fixture.limits.MaxActive = 1, 1
	runtime := fixture.runtime(t, nil)
	start := fixture.now
	first := beginRelaySessionTestChallenge(t, runtime, fixture)
	firstToken := finishRelaySessionTestChallenge(t, runtime, fixture, first,
		signRelaySessionTestChallenge(t, first, fixture.key), fixture.binding, nil)
	expiring := beginRelaySessionTestChallenge(t, runtime, fixture)
	if _, err := runtime.begin(fixture.claim, fixture.binding); !errors.Is(err, errRelaySessionCapacity) {
		t.Fatalf("begin when pending full = %v", err)
	}
	fixture.now = time.UnixMilli(expiring.ExpiresMS)
	finishRelaySessionTestChallenge(t, runtime, fixture, expiring, signRelaySessionTestChallenge(t, expiring, fixture.key), fixture.binding, errRelaySessionDenied)
	fixture.now = fixture.now.Add(-time.Millisecond)
	finishRelaySessionTestChallenge(t, runtime, fixture, expiring, signRelaySessionTestChallenge(t, expiring, fixture.key), fixture.binding, errRelaySessionDenied)
	fixture.now = time.UnixMilli(expiring.ExpiresMS)
	replacement := beginRelaySessionTestChallenge(t, runtime, fixture)
	finishRelaySessionTestChallenge(t, runtime, fixture, replacement,
		signRelaySessionTestChallenge(t, replacement, fixture.key), fixture.binding, errRelaySessionCapacity)
	fixture.now = start.Add(fixture.limits.SessionTTL)
	resolveRelaySessionTestCredential(t, runtime, fixture, firstToken, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
	fixture.now = fixture.now.Add(-time.Millisecond)
	resolveRelaySessionTestCredential(t, runtime, fixture, firstToken, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
	fixture.now = start.Add(fixture.limits.SessionTTL)
	last := beginRelaySessionTestChallenge(t, runtime, fixture)
	token := finishRelaySessionTestChallenge(t, runtime, fixture, last, signRelaySessionTestChallenge(t, last, fixture.key), fixture.binding, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, nil)
	pending := beginRelaySessionTestChallenge(t, runtime, fixture)
	runtime.stop()
	if len(runtime.active) != 0 || len(runtime.pending) != 0 {
		t.Fatal("stopping the Relay retained credentials")
	}
	resolveRelaySessionTestCredential(t, runtime, fixture, token, fixture.binding, relayRequestSubmit, errRelaySessionDenied)
	finishRelaySessionTestChallenge(t, runtime, fixture, pending, signRelaySessionTestChallenge(t, pending, fixture.key), fixture.binding, errRelaySessionDenied)
	if _, err := runtime.begin(fixture.claim, fixture.binding); !errors.Is(err, errRelaySessionDenied) {
		t.Fatalf("begin on stopped Relay = %v", err)
	}
}

func TestQualifiedRelayCombinedActiveAndPendingCapacity(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	runtime := fixture.runtime(t, nil)
	runtime.maxCombinedConnections = 1
	first := beginRelaySessionTestChallenge(t, runtime, fixture)
	otherBinding := sha256.Sum256([]byte("other connection"))
	if _, err := runtime.begin(fixture.claim, otherBinding); !errors.Is(err, errRelaySessionCapacity) {
		t.Fatalf("pending plus new connection = %v", err)
	}
	finishRelaySessionTestChallenge(t, runtime, fixture, first,
		signRelaySessionTestChallenge(t, first, fixture.key), fixture.binding, nil)
	if _, err := runtime.begin(fixture.claim, otherBinding); !errors.Is(err, errRelaySessionCapacity) {
		t.Fatalf("active plus new connection = %v", err)
	}
	fixture.now = fixture.now.Add(fixture.limits.SessionTTL)
	if _, err := runtime.begin(fixture.claim, otherBinding); err != nil {
		t.Fatalf("expired active connection did not release capacity: %v", err)
	}
}
