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
)

type resetHandshakeTestHost struct {
	t          *testing.T
	fixture    relayResetTestFixture
	binding    relayHostBinding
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
	return &resetHandshakeTestHost{t: t, fixture: fixture, old: old,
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
		request.PreviousRelayID != host.fixture.previous.scope.RelayID || request.PreviousGeneration != host.fixture.previous.scope.GenerationID ||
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
