package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func relayHostObservationFixture() (relayHostBinding, relayHostAuthorityHead, [32]byte, time.Time) {
	return relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		relayHostAuthorityHead{Revision: 2, Operation: strings.Repeat("d", 64), Digest: strings.Repeat("e", 64)},
		sha256.Sum256([]byte("fixture-only private runtime key")), time.Unix(1_800_000_000, 0)
}

func relayHostTestMAC(t *testing.T, secret [32]byte, domain string, request relayHostObservationRequest) string {
	t.Helper()
	frame, err := signatureFrame(domain, request.Project, request.RelayID, request.Generation, request.RuntimeID,
		request.Nonce, strconv.FormatInt(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	digest := hmac.New(sha256.New, secret[:])
	digest.Write(frame)
	return hex.EncodeToString(digest.Sum(nil))
}

func validRelayHostTestResponse(t *testing.T, secret [32]byte, request relayHostObservationRequest) relayHostObservationResponse {
	t.Helper()
	if expected := relayHostTestMAC(t, secret, "pawtalk-relay-host-observation-request-v1", request); !hmac.Equal([]byte(expected), []byte(request.MAC)) {
		t.Fatal("request was not authenticated under the request MAC domain")
	}
	return relayHostObservationResponse{MAC: relayHostTestMAC(t, secret, "pawtalk-relay-host-observation-response-v1", request)}
}

func TestManagedRelaySessionUsesProvisionedHostBinding(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	binding, head, secret, _ := relayHostObservationFixture()
	binding.RelayID, binding.Generation = fixture.scope.RelayID, fixture.scope.GenerationID
	clock := func() time.Time { return fixture.now }
	runtime, err := newManagedRelaySessionRuntime(fixture.store, binding, fixture.limits, clock, fixture.authorize)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.stop)
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	if challenge.RuntimeID != binding.RuntimeID || runtime.hostBinding(binding.Project) != binding {
		t.Fatal("challenge or host requests lost the provisioned runtime identity")
	}
	otherProject := "pawtalk-111111111111"
	if runtime.hostBinding(otherProject).valid() {
		t.Fatal("managed runtime produced a binding for another project")
	}
	observe := func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
		return validRelayHostTestResponse(t, secret, request), nil
	}
	exact, err := queryRelayHostObservation(t.Context(), binding, head, secret, clock, observe)
	if err != nil || !runtime.matchesHostObservation(binding.Project, head, exact) ||
		runtime.matchesHostObservation(otherProject, head, exact) {
		t.Fatalf("managed observation did not stay scoped to its launch: %v", err)
	}
	binding.RuntimeID = strings.Repeat("f", 32)
	foreign, err := queryRelayHostObservation(t.Context(), binding, head, secret, clock, observe)
	if err != nil || runtime.matchesHostObservation(binding.Project, head, foreign) {
		t.Fatalf("accepted observation issued for another runtime: %v", err)
	}
	binding.RuntimeID = ""
	if _, err := newManagedRelaySessionRuntime(fixture.store, binding, fixture.limits, clock, fixture.authorize); !errors.Is(err, errRelaySessionDenied) {
		t.Fatalf("invalid managed binding: %v", err)
	}
}

func TestRelayHostObservationBindsCurrentAuthority(t *testing.T) {
	binding, head, secret, now := relayHostObservationFixture()
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var firstNonce string
	for range 2 {
		observation, err := queryRelayHostObservation(ctx, binding, head, secret, func() time.Time { return now },
			func(callCtx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
				deadline, ok := callCtx.Deadline()
				if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > 5*time.Second {
					t.Errorf("exchange deadline has %v remaining", remaining)
				}
				if request.relayHostBinding != binding || request.Head != head || request.IssuedAtMS != now.UnixMilli() ||
					request.ExpiresAtMS != now.Add(5*time.Second).UnixMilli() || !validHexID(request.Nonce, 64) || request.Nonce == firstNonce {
					t.Fatal("incorrect request binding, timing or nonce reuse")
				}
				firstNonce = request.Nonce
				return validRelayHostTestResponse(t, secret, request), nil
			})
		if err != nil || !observation.matches(binding, scope, head, now) ||
			!observation.matches(binding, scope, head, now.Add(5*time.Second-time.Millisecond)) {
			t.Fatalf("exact observation was not accepted: %v", err)
		}
		otherBinding := binding
		otherBinding.RuntimeID = strings.Repeat("1", 32)
		otherScope := scope
		otherScope.GenerationID = strings.Repeat("1", 64)
		otherHead := head
		otherHead.Revision++
		if observation.matches(otherBinding, scope, head, now) || observation.matches(binding, otherScope, head, now) ||
			observation.matches(binding, scope, otherHead, now) || observation.matches(binding, scope, head, now.Add(-time.Millisecond)) ||
			observation.matches(binding, scope, head, now.Add(5*time.Second)) {
			t.Fatal("observation outlived its exact binding, scope, head or time window")
		}
		observation.deadline = time.Now().Add(-time.Second)
		if observation.matches(binding, scope, head, now) {
			t.Fatal("valid wall clock revived an observation after its monotonic deadline")
		}
	}
}

func TestRelayHostObservationRejectsReplayAndMismatchedMAC(t *testing.T) {
	binding, head, secret, now := relayHostObservationFixture()
	clock := func() time.Time { return now }
	var old relayHostObservationResponse
	if _, err := queryRelayHostObservation(t.Context(), binding, head, secret, clock,
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			old = validRelayHostTestResponse(t, secret, request)
			return old, nil
		}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		response func(relayHostObservationRequest) relayHostObservationResponse
	}{
		{"old response", func(relayHostObservationRequest) relayHostObservationResponse { return old }},
		{"request reflection", func(request relayHostObservationRequest) relayHostObservationResponse {
			return relayHostObservationResponse{MAC: request.MAC}
		}},
		{"wrong runtime", func(request relayHostObservationRequest) relayHostObservationResponse {
			request.RuntimeID = strings.Repeat("1", 32)
			return relayHostObservationResponse{MAC: relayHostTestMAC(t, secret, "pawtalk-relay-host-observation-response-v1", request)}
		}},
		{"wrong head", func(request relayHostObservationRequest) relayHostObservationResponse {
			request.Head.Digest = strings.Repeat("1", 64)
			return relayHostObservationResponse{MAC: relayHostTestMAC(t, secret, "pawtalk-relay-host-observation-response-v1", request)}
		}},
		{"wrong expiry", func(request relayHostObservationRequest) relayHostObservationResponse {
			request.ExpiresAtMS++
			return relayHostObservationResponse{MAC: relayHostTestMAC(t, secret, "pawtalk-relay-host-observation-response-v1", request)}
		}},
		{"invalid MAC", func(relayHostObservationRequest) relayHostObservationResponse {
			return relayHostObservationResponse{MAC: strings.Repeat("z", 64)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation, err := queryRelayHostObservation(t.Context(), binding, head, secret, clock,
				func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
					return tc.response(request), nil
				})
			if !errors.Is(err, errRelayHostObservationDenied) || observation != (verifiedRelayHostObservation{}) {
				t.Fatalf("nonmatching observation returned authority: %v", err)
			}
		})
	}
}

func TestRelayHostObservationRejectsUnavailableAndStaleExchange(t *testing.T) {
	binding, head, secret, start := relayHostObservationFixture()
	now := start
	clock := func() time.Time { return now }
	transportError := errors.New("fixture host transport unavailable")
	if observation, err := queryRelayHostObservation(t.Context(), binding, head, secret, clock,
		func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
			return relayHostObservationResponse{}, transportError
		}); !errors.Is(err, transportError) || observation != (verifiedRelayHostObservation{}) {
		t.Fatalf("unavailable transport returned authority: %v", err)
	}
	for _, delay := range []time.Duration{5 * time.Second, -time.Millisecond} {
		now = start
		observation, err := queryRelayHostObservation(t.Context(), binding, head, secret, clock,
			func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
				now = now.Add(delay)
				return validRelayHostTestResponse(t, secret, request), nil
			})
		if !errors.Is(err, errRelayHostObservationDenied) || observation != (verifiedRelayHostObservation{}) {
			t.Fatalf("exchange with clock change %v returned authority: %v", delay, err)
		}
	}
	now = start
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	observation, err := queryRelayHostObservation(ctx, binding, head, secret, clock,
		func(callCtx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			cancel()
			if !errors.Is(callCtx.Err(), context.Canceled) {
				t.Error("exchange did not inherit cancellation")
			}
			return validRelayHostTestResponse(t, secret, request), nil
		})
	if !errors.Is(err, errRelayHostObservationDenied) || observation != (verifiedRelayHostObservation{}) {
		t.Fatalf("cancelled exchange returned authority: %v", err)
	}
	unexpected := func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
		t.Error("exchange called without valid inputs")
		return relayHostObservationResponse{}, nil
	}
	for _, input := range []struct {
		ctx    context.Context
		secret [32]byte
		clock  func() time.Time
	}{
		{t.Context(), [32]byte{}, clock},
		{ctx, secret, clock},
		{t.Context(), secret, func() time.Time { return time.Time{} }},
		{t.Context(), secret, func() time.Time { return time.UnixMilli(relayHostSafeInteger) }},
	} {
		observation, err := queryRelayHostObservation(input.ctx, binding, head, input.secret, input.clock, unexpected)
		if !errors.Is(err, errRelayHostObservationDenied) || observation != (verifiedRelayHostObservation{}) {
			t.Fatalf("invalid query returned authority: %v", err)
		}
	}
	if observation, err := queryRelayHostObservation(t.Context(), binding, head, secret, clock, nil); !errors.Is(err, errRelayHostObservationDenied) || observation != (verifiedRelayHostObservation{}) {
		t.Fatalf("missing exchange returned authority: %v", err)
	}
}
