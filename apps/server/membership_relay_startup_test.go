package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestClosedOnlyV3DiagnosticUsesAuthenticatedCapability(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	head := testRelayAuthorityGenesis(t, fixture, authority)
	binding := testRelayStartupBinding(fixture)
	secret := [32]byte{4, 5}
	clock := func() time.Time { return fixture.now }
	tx := fixture.tx(t)
	_, digest, err := readRelayDenyPolicyRows(t.Context(), tx, 16)
	_ = tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	legacyCalls := 0
	observe := func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
		legacyCalls++
		return relayHostObservationResponse{}, errors.New("v3 must not use legacy OBSERVE")
	}
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string `json:"operation"`
			Request   struct {
				relayDenyPolicyRequest
				Head relayHostAuthorityHead `json:"head"`
			} `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != relayDenyPolicyDiscovery ||
			envelope.Request.Head != head {
			return nil, errRelayDenyPolicyWire
		}
		fields := appendRelayDenyHead(envelope.Request.relayDenyPolicyRequest.fields(), head)
		mac, err := relayDenyPolicyMAC(secret, relayDenyPolicyDiscovery, "response", append(fields, "available", digest))
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"version": 1, "status": "available", "policyDigest": digest,
			"mac": hex.EncodeToString(mac)})
	}
	if err := verifyStandaloneRelayAuthorityDiagnosticV3(t.Context(), fixture.store, binding, secret,
		clock, exchange, observe); err != nil || legacyCalls != 1 {
		t.Fatalf("v3 closed-only proof = %v; v2 probes = %d", err, legacyCalls)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, head, nil)
	expectRelayAuthorityGrantCount(t, fixture, 0)
	digest = strings.Repeat("f", 64)
	if err := verifyStandaloneRelayAuthorityDiagnosticV3(t.Context(), fixture.store, binding, secret,
		clock, exchange, observe); err == nil || legacyCalls != 2 {
		t.Fatal("accepted signed digest for another SQL policy or fell back to v2")
	}
	if err := verifyStandaloneRelayAuthorityDiagnosticV3(t.Context(), fixture.store, binding, secret,
		clock, func(context.Context, []byte) ([]byte, error) {
			return []byte(`{"version":1,"status":"available","policyDigest":"broken","mac":"bad"}`), nil
		}, observe); err == nil || legacyCalls != 3 {
		t.Fatal("accepted malformed v3 capability or retried v2 after v3 failure")
	}
	validDigest := strings.Repeat("a", 64)
	for _, variant := range []struct {
		name     string
		exchange exchangeRelayDenyPolicy
	}{
		{"invalid MAC", func(context.Context, []byte) ([]byte, error) {
			return json.Marshal(map[string]any{"version": 1, "status": "available", "policyDigest": validDigest,
				"mac": strings.Repeat("0", 64)})
		}},
		{"timeout", func(context.Context, []byte) ([]byte, error) {
			return nil, context.DeadlineExceeded
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			before := legacyCalls
			if err := verifyStandaloneRelayAuthorityDiagnosticV3(t.Context(), fixture.store, binding, secret,
				clock, variant.exchange, observe); err == nil || legacyCalls != before+1 {
				t.Fatalf("v3 %s accepted or retried v2: %v, v2 probes %d", variant.name, err, legacyCalls-before)
			}
		})
	}
}

func TestClosedOnlyV2DiagnosticUsesAuthenticatedLegacyObservation(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	head := testRelayAuthorityGenesis(t, fixture, authority)
	binding := testRelayStartupBinding(fixture)
	secret := [32]byte{4, 5}
	called := 0
	v3Called := false
	err := verifyStandaloneRelayAuthorityDiagnosticV3(t.Context(), fixture.store, binding, secret,
		func() time.Time { return fixture.now },
		func(context.Context, []byte) ([]byte, error) {
			v3Called = true
			return nil, errRelayDenyPolicyWire
		},
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			called++
			if request.Head != head {
				t.Fatal("v2 fallback changed F head")
			}
			return validRelayHostTestResponse(t, secret, request), nil
		})
	if err != nil || called != 1 || v3Called {
		t.Fatalf("v2 diagnostic = %v, v2 calls %d, v3 called %v", err, called, v3Called)
	}
}

func TestRelayStartupBindingRequiresCanonicalJSON(t *testing.T) {
	binding, _, _, _ := relayHostObservationFixture()
	canonical, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := parseRelayStartupBinding(string(canonical)); err != nil || parsed != binding {
		t.Fatalf("parse canonical startup binding = (%+v, %v), want %+v", parsed, err, binding)
	}
	raw := string(canonical)
	for _, tc := range []struct{ name, input string }{
		{"absent", ""},
		{"null", "null"},
		{"array", "[" + raw + "]"},
		{"leading space", " " + raw},
		{"trailing newline", raw + "\n"},
		{"second object", raw + raw},
		{"reordered fields", `{"runtimeId":"` + binding.RuntimeID + `",` + raw[1:strings.LastIndex(raw, `,"runtimeId"`)] + "}"},
		{"duplicate field", raw[:len(raw)-1] + `,"project":"` + binding.Project + `"}`},
		{"unknown field", raw[:len(raw)-1] + `,"extra":true}`},
		{"missing runtime", raw[:strings.LastIndex(raw, `,"runtimeId"`)] + "}"},
		{"case-insensitive field", strings.Replace(raw, `"relayId"`, `"RelayId"`, 1)},
		{"escaped equivalent value", strings.Replace(raw, "pawtalk-", `\u0070awtalk-`, 1)},
		{"noncanonical ID", strings.Replace(raw, binding.RuntimeID, strings.ToUpper(binding.RuntimeID), 1)},
		{"invalid project", strings.Replace(raw, binding.Project, "outside-managed-project", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if parsed, err := parseRelayStartupBinding(tc.input); err == nil || parsed != (relayHostBinding{}) {
				t.Fatalf("noncanonical startup input returned a binding: %v", err)
			}
		})
	}
}

func testRelayStartupBinding(fixture *relaySessionTestFixture) relayHostBinding {
	return relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("3", 32)}
}

func TestStandaloneNoOwnerDiagnosticCannotInitializeGenesis(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	binding := testRelayStartupBinding(fixture)
	_, _, secret, _ := relayHostObservationFixture()
	called := false
	err := verifyStandaloneRelayAuthorityDiagnostic(t.Context(), fixture.store, binding, secret,
		func() time.Time { return fixture.now },
		func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
			called = true
			return relayHostObservationResponse{}, nil
		})
	if err == nil || called {
		t.Fatalf("no-owner diagnostic accepted missing authority or contacted Host: err=%v called=%v", err, called)
	}
	if count := relayGenesisTableCount(t, fixture); count != 0 {
		t.Fatalf("no-owner diagnostic installed %d Relay tables", count)
	}

	// An existing checkpoint may be observed, but observation still cannot
	// create a grant or revise the head.
	roster := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: roster.store.db, scope: roster.scope, maxRows: 16}
	head := testRelayAuthorityGenesis(t, roster, authority)
	binding = testRelayStartupBinding(roster)
	called = false
	err = verifyStandaloneRelayAuthorityDiagnostic(t.Context(), roster.store, binding, secret,
		func() time.Time { return roster.now },
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			called = true
			if request.Head != head {
				t.Fatal("diagnostic did not observe the exact existing head")
			}
			return validRelayHostTestResponse(t, secret, request), nil
		})
	if err != nil || !called {
		t.Fatalf("existing head diagnostic = %v, contacted Host %v", err, called)
	}
	expectRelayAuthorityCurrent(t, roster, authority, head, nil)
	expectRelayAuthorityGrantCount(t, roster, 0)
}

func TestRelayStartupAuthorityConfirmsExistingCheckpoint(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	head := testRelayAuthorityGenesis(t, fixture, authority)
	_, _, secret, _ := relayHostObservationFixture()
	binding := testRelayStartupBinding(fixture)
	clock := func() time.Time { return fixture.now }
	called := 0
	if err := verifyRelayStartupAuthority(t.Context(), fixture.store, binding, secret, clock,
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			called++
			if request.relayHostBinding != binding || request.Head != head {
				t.Fatal("startup queried Manager for a different binding or checkpoint")
			}
			return validRelayHostTestResponse(t, secret, request), nil
		}); err != nil || called != 1 {
		t.Fatalf("existing authority verification = %v, exchange calls %d", err, called)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, head, nil)
	expectRelayAuthorityGrantCount(t, fixture, 0)
	if err := verifyRelayStartupAuthority(t.Context(), fixture.store, binding, secret, clock,
		func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			return relayHostObservationResponse{MAC: request.MAC}, nil
		}); err == nil {
		t.Fatal("reflected request MAC authenticated startup")
	}
	expectRelayAuthorityCurrent(t, fixture, authority, head, nil)
}

func TestRelayStartupAuthorityRejectsMissingOrMismatchedStateWithoutWriting(t *testing.T) {
	_, _, secret, _ := relayHostObservationFixture()
	noExchange := func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
		t.Error("startup contacted Manager without a matching local authority")
		return relayHostObservationResponse{}, nil
	}
	for _, state := range []string{"pristine", "initialized schema", "different generation"} {
		t.Run(state, func(t *testing.T) {
			var fixture *relaySessionTestFixture
			if state == "pristine" {
				fixture = newRelaySessionTestFixture(t)
			} else {
				fixture = newRelayRosterTestFixture(t)
			}
			binding := testRelayStartupBinding(fixture)
			var head relayHostAuthorityHead
			if state == "different generation" {
				authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
				head = testRelayAuthorityGenesis(t, fixture, authority)
				binding.Generation = strings.Repeat("4", 64)
			}
			clock := func() time.Time { return fixture.now }
			if err := verifyRelayStartupAuthority(t.Context(), fixture.store, binding, secret, clock, noExchange); err == nil {
				t.Fatal("startup accepted missing or mismatched authority")
			}
			var tables int
			if err := fixture.store.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='relay_server_authority'").Scan(&tables); err != nil {
				t.Fatal(err)
			}
			if state == "pristine" {
				if tables != 0 {
					t.Fatal("startup initialized missing authority schema")
				}
				return
			}
			if tables != 1 {
				t.Fatal("startup removed existing authority schema")
			}
			if state == "initialized schema" {
				var checkpoints int
				if err := fixture.store.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM relay_server_authority").Scan(&checkpoints); err != nil || checkpoints != 0 {
					t.Fatalf("startup initialized checkpoint: count %d, error %v", checkpoints, err)
				}
				return
			}
			authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
			expectRelayAuthorityCurrent(t, fixture, authority, head, nil)
		})
	}
}

func TestRelayStartupAuthorityRechecksTheWriterAfterManagerExchange(t *testing.T) {
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 16}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	_, _, secret, _ := relayHostObservationFixture()
	binding := testRelayStartupBinding(fixture)
	clock := func() time.Time { return fixture.now }
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	mutation := relayAuthorityTestGrantMutation(fixture, "changed-during-startup")
	next, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	err = verifyRelayStartupAuthority(ctx, fixture.store, binding, secret, clock,
		func(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if request.Head != genesis {
				t.Fatal("unexpected checkpoint before outside mutation")
			}
			// Commit using the same pool during the exchange. Holding the original
			// writer open would prevent this legitimate concurrent state change.
			if err := authority.commitPrepared(ctx, genesis, next, mutation); err != nil {
				return relayHostObservationResponse{}, err
			}
			changed = true
			return validRelayHostTestResponse(t, secret, request), nil
		})
	if err == nil || !changed {
		t.Fatalf("startup did not reject a valid stale Manager reply after checking outside its first writer: %v", err)
	}
	expectRelayAuthorityCurrent(t, fixture, authority, next, nil)
	expectRelayAuthorityGrantCount(t, fixture, 1)
}
