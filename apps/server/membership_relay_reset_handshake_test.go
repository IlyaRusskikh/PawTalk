package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type resetHandshakeTestHost struct {
	t          *testing.T
	fixture    relayResetTestFixture
	binding    relayHostBinding
	prior      relaypolicy.FriendCodeScope
	secret     [32]byte
	old        relayHostAuthorityHead
	actions    []string
	nonces     map[string]bool
	issued     bool
	finalized  bool
	observed   int
	forge      bool
	failBefore error
	loseAfter  error
}

func newResetHandshakeTestHost(t *testing.T) *resetHandshakeTestHost {
	t.Helper()
	fixture := newRelayResetTestFixture(t, newRelayRosterTestFixture(t))
	old := fixture.seedOldAuthority(t, strings.Repeat("c", 64))
	return &resetHandshakeTestHost{t: t, fixture: fixture, old: old, prior: fixture.previous.scope,
		binding: relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: fixture.successor.scope.RelayID,
			Generation: fixture.successor.scope.GenerationID, RuntimeID: strings.Repeat("d", 32)},
		secret: sha256.Sum256([]byte("fixture-only generation reset key")), nonces: make(map[string]bool)}
}

func resetHandshakeTestMAC(t *testing.T, secret [32]byte, domain string, request relayHostResetRequest) string {
	t.Helper()
	frame, err := signatureFrame(domain, request.Project, request.RelayID, request.Generation, request.RuntimeID,
		request.Nonce, request.Action, request.PreviousRelayID, request.PreviousGeneration,
		strconv.FormatInt(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	digest := hmac.New(sha256.New, secret[:])
	digest.Write(frame)
	return hex.EncodeToString(digest.Sum(nil))
}

func (host *resetHandshakeTestHost) exchange(_ context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
	host.t.Helper()
	if request.relayHostBinding != host.binding || request.Head != host.fixture.approved ||
		request.PreviousRelayID != host.prior.RelayID || request.PreviousGeneration != host.prior.GenerationID ||
		!validHexID(request.Nonce, 64) || host.nonces[request.Nonce] || request.IssuedAtMS != host.fixture.now.UnixMilli() ||
		request.ExpiresAtMS != host.fixture.now.Add(5*time.Second).UnixMilli() {
		host.t.Fatal("reset request did not match both scopes, approved head, nonce or deadline")
	}
	host.nonces[request.Nonce] = true
	if want := resetHandshakeTestMAC(host.t, host.secret, "pawtalk-relay-host-reset-request-v1", request); !hmac.Equal([]byte(request.MAC), []byte(want)) {
		host.t.Fatal("reset request did not authenticate under the reset request domain")
	}
	host.actions = append(host.actions, request.Action)
	switch request.Action {
	case "authorize":
		if host.issued {
			host.t.Error("already committed successor tried to obtain another reset permit")
			return relayHostObservationResponse{}, errRelayHostObservationDenied
		}
		expectRelayAuthorityCurrent(host.t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
		expectRelayResetMetadata(host.t, host.fixture, true)
		if host.forge {
			return relayHostObservationResponse{MAC: request.MAC}, nil
		}
		host.issued = true
	case "finalize":
		if !host.issued || host.finalized {
			host.t.Error("unexpected finalize outside the issued reset permit")
			return relayHostObservationResponse{}, errRelayHostObservationDenied
		}
		expectRelayAuthorityCurrent(host.t, host.fixture.relaySessionTestFixture, host.fixture.successor, host.fixture.approved, nil)
		expectRelayResetMetadata(host.t, host.fixture, false)
		if host.failBefore != nil {
			return relayHostObservationResponse{}, host.failBefore
		}
		host.finalized = true
		if host.loseAfter != nil {
			return relayHostObservationResponse{}, host.loseAfter
		}
	default:
		host.t.Fatalf("unknown reset action: %q", request.Action)
	}
	return relayHostObservationResponse{MAC: resetHandshakeTestMAC(host.t, host.secret, "pawtalk-relay-host-reset-response-v1", request)}, nil
}

func (host *resetHandshakeTestHost) observe(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	host.t.Helper()
	host.observed++
	if request.relayHostBinding != host.binding || request.Head != host.fixture.approved {
		host.t.Fatal("ordinary observation did not request the exact successor")
	}
	if !host.finalized {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	return validRelayHostTestResponse(host.t, host.secret, request), nil
}

func (host *resetHandshakeTestHost) reset() error {
	return coordinateRelayGenerationReset(host.t.Context(), host.fixture.store, host.binding, host.fixture.previous.scope,
		host.fixture.approved, host.secret, func() time.Time { return host.fixture.now }, host.exchange, host.observe)
}

func TestRelayResetHandshakeRequiresAuthenticAuthorizeBeforeSQL(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	host.forge = true
	if err := host.reset(); err == nil {
		t.Fatal("reflected reset request was accepted as permission")
	}
	if !slices.Equal(host.actions, []string{"authorize"}) || host.observed != 0 {
		t.Fatalf("denied reset exchanged actions %v and %d observations", host.actions, host.observed)
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
	expectRelayResetMetadata(t, host.fixture, true)
}

func TestRelayResetHandshakeRollsBackWhenPermitExpiresInsideWriter(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	var expiresAt time.Time
	readsAfterAuthorize := 0
	expiredInsideWriter := false
	clock := func() time.Time {
		if !expiresAt.IsZero() {
			readsAfterAuthorize++
			// Reply verification, writer acquisition, the delete check and
			// the schema check all see a live permit. The precommit check
			// sees the signed expiry.
			if readsAfterAuthorize >= 5 {
				expiredInsideWriter = expiredInsideWriter || host.fixture.store.db.Stats().InUse == 1
				return expiresAt
			}
		}
		return host.fixture.now
	}
	exchange := func(ctx context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
		response, err := host.exchange(ctx, request)
		if err == nil && request.Action == "authorize" {
			expiresAt = time.UnixMilli(request.ExpiresAtMS)
		}
		return response, err
	}
	err := coordinateRelayGenerationReset(t.Context(), host.fixture.store, host.binding, host.fixture.previous.scope,
		host.fixture.approved, host.secret, clock, exchange, host.observe)
	if !errors.Is(err, errRelayHostObservationDenied) || !expiredInsideWriter || !host.issued ||
		!slices.Equal(host.actions, []string{"authorize"}) || host.observed != 0 {
		t.Fatalf("expired reset = %v, writer held=%v, actions=%v, observations=%d", err, expiredInsideWriter, host.actions, host.observed)
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.successor, relayHostAuthorityHead{}, errRelayServerAuthorityMismatch)
	expectRelayResetMetadata(t, host.fixture, true)
}

func TestRelayResetHandshakeCommitsBeforeFinalizeAndUsesNormalProofOnRetry(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	if err := host.reset(); err != nil {
		t.Fatalf("complete reset handshake: %v", err)
	}
	if err := host.reset(); err != nil {
		t.Fatalf("retry already-finalized reset: %v", err)
	}
	if !slices.Equal(host.actions, []string{"authorize", "finalize"}) || host.observed != 2 || !host.finalized {
		t.Fatalf("reset path used actions %v, %d observations, finalized=%v", host.actions, host.observed, host.finalized)
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.successor, host.fixture.approved, nil)
	expectRelayResetMetadata(t, host.fixture, false)
}

func TestRelayResetHandshakeRetriesOnlyFinalizeAfterUnfinishedHostWrite(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	host.failBefore = errors.New("fixture Manager did not write finalize")
	if err := host.reset(); err == nil || host.finalized {
		t.Fatalf("unfinished finalize was reported as successful: %v", err)
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.successor, host.fixture.approved, nil)
	expectRelayResetMetadata(t, host.fixture, false)
	host.failBefore = nil
	if err := host.reset(); err != nil {
		t.Fatalf("recover exact locally committed reset: %v", err)
	}
	if !slices.Equal(host.actions, []string{"authorize", "finalize", "finalize"}) || !host.finalized {
		t.Fatalf("unfinished host write did not recover with finalize only: %v", host.actions)
	}
}

func TestRelayResetHandshakeDoesNotReauthorizeAfterLostFinalizeReply(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	host.loseAfter = errors.New("fixture lost reply after Manager finalized")
	if err := host.reset(); err == nil || !host.finalized {
		t.Fatalf("lost finalize reply was not detected after Manager committed: %v", err)
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.successor, host.fixture.approved, nil)
	if err := host.reset(); err != nil {
		t.Fatalf("recover lost reply from current Manager observation: %v", err)
	}
	if !slices.Equal(host.actions, []string{"authorize", "finalize"}) || host.observed != 1 {
		t.Fatalf("lost finalize reply triggered a repeated mutation: %v, observations %d", host.actions, host.observed)
	}
}

func TestRelayResetHandshakeDeniesWrongTargetBeforeContactingManager(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	approved := host.fixture.approved
	approved.Digest = strings.Repeat("4", 64)
	if err := coordinateRelayGenerationReset(t.Context(), host.fixture.store, host.binding, host.fixture.previous.scope,
		approved, host.secret, func() time.Time { return host.fixture.now }, host.exchange, host.observe); err == nil {
		t.Fatal("reset accepted a non-pristine target digest")
	}
	if len(host.actions) != 0 || host.observed != 0 {
		t.Fatal("wrong target reached the Manager")
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.previous, host.old, nil)
	expectRelayResetMetadata(t, host.fixture, true)
	if err := host.reset(); err != nil {
		t.Fatal(err)
	}
	wrongTarget, err := planRelayGenesis(t.Context(), host.fixture.successor.scope, strings.Repeat("5", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinateRelayGenerationReset(t.Context(), host.fixture.store, host.binding, host.fixture.previous.scope,
		wrongTarget, host.secret, func() time.Time { return host.fixture.now }, host.exchange, host.observe); err == nil {
		t.Fatal("locally committed successor accepted a different reset operation")
	}
	if !slices.Equal(host.actions, []string{"authorize", "finalize"}) || host.observed != 1 {
		t.Fatal("different target reached the Manager after the exact reset committed")
	}
	expectRelayAuthorityCurrent(t, host.fixture.relaySessionTestFixture, host.fixture.successor, host.fixture.approved, nil)
}

func TestRelayRestoredResetDoesNotUseImportedScopeForHostAuthorization(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	host.prior = relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("2", 64)}
	ctx, fixture := t.Context(), host.fixture
	clock := func() time.Time { return fixture.now }
	archive, err := fixture.successor.inspectRestoredResetSource(ctx, fixture.approved)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinateRelayGenerationReset(ctx, fixture.store, host.binding, host.prior,
		fixture.approved, host.secret, clock, host.exchange, host.observe); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("ordinary reset of a different archived scope = %v", err)
	}
	if len(host.actions) != 0 {
		t.Fatal("ordinary reset asked for a permit on unrelated storage")
	}
	host.forge = true
	if err := coordinateRelayRestoredGenerationReset(ctx, fixture.store, host.binding, host.prior,
		fixture.approved, archive, host.secret, clock, host.exchange, host.observe); err == nil {
		t.Fatal("accepted restored scope without host permission")
	}
	expectRelayResetMetadata(t, fixture, true)
	host.forge = false
	if err := coordinateRelayRestoredGenerationReset(ctx, fixture.store, host.binding, host.prior,
		fixture.approved, archive, host.secret, clock, host.exchange, host.observe); err != nil {
		t.Fatal(err)
	}
	committed, err := fixture.successor.inspectRestoredResetSource(ctx, fixture.approved)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinateRelayRestoredGenerationReset(ctx, fixture.store, host.binding, host.prior,
		fixture.approved, committed, host.secret, clock, host.exchange, host.observe); err != nil {
		t.Fatalf("exact successor did not support retry: %v", err)
	}
	expectRelayResetMetadata(t, fixture, false)
	expectRelayAuthorityCurrent(t, fixture.relaySessionTestFixture, fixture.successor, fixture.approved, nil)
	if !slices.Equal(host.actions, []string{"authorize", "authorize", "finalize"}) || host.observed != 2 {
		t.Fatalf("exchanged actions %v and %d observations", host.actions, host.observed)
	}
}

func TestRelayRestoredResetChecksImportedScopeAgainInsideWriter(t *testing.T) {
	host := newResetHandshakeTestHost(t)
	host.prior.GenerationID = strings.Repeat("2", 64)
	ctx, fixture := t.Context(), host.fixture
	changed := strings.Repeat("3", 64)
	archive, err := fixture.successor.inspectRestoredResetSource(ctx, fixture.approved)
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(ctx context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
		proof, err := host.exchange(ctx, request)
		if err != nil || request.Action != relayHostResetAuthorize {
			return proof, err
		}
		_, err = fixture.store.db.ExecContext(ctx, "UPDATE relay_server_authority SET generation_id=? WHERE id=1", changed)
		return proof, err
	}
	err = coordinateRelayRestoredGenerationReset(ctx, fixture.store, host.binding, host.prior, fixture.approved,
		archive, host.secret, func() time.Time { return fixture.now }, exchange, host.observe)
	if !errors.Is(err, errRelayServerAuthorityMismatch) || !slices.Equal(host.actions, []string{"authorize"}) {
		t.Fatalf("changed local source = %v after actions %v", err, host.actions)
	}
	expectRelayResetMetadata(t, fixture, true)
}

func TestRelayRestoredResetDeniesInconsistentArchiveBeforePermit(t *testing.T) {
	for _, test := range []struct {
		name    string
		changes []string
	}{
		{"orphaned policy rows", []string{"DELETE FROM relay_server_authority"}},
		{"foreign scoped row", []string{
			"PRAGMA defer_foreign_keys=ON",
			"UPDATE relay_session_rosters SET generation_id='" + strings.Repeat("3", 64) + "'",
			"UPDATE relay_session_roster_history SET generation_id='" + strings.Repeat("3", 64) + "'",
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newResetHandshakeTestHost(t)
			fixture := host.fixture
			tx := fixture.tx(t)
			defer tx.Rollback()
			for _, change := range test.changes {
				if _, err := tx.ExecContext(t.Context(), change); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.successor.inspectRestoredResetSource(t.Context(), fixture.approved); !errors.Is(err, errRelayServerAuthorityMismatch) {
				t.Fatalf("invalid archive preflight = %v", err)
			}
			expectRelayResetMetadata(t, fixture, true)
		})
	}
}
