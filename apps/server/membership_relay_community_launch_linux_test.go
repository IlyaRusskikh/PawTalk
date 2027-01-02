package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCommunityDisclosureLaunchPlanRequiresExactHostBinding(t *testing.T) {
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("1", 64),
		Generation: strings.Repeat("2", 64), RuntimeID: strings.Repeat("3", 32)}
	plan := communityDisclosureLaunchPlan{Scope: relayCommunityAuthorityScope{Project: binding.Project,
		ServerID: strings.Repeat("4", 32), CutoverDigest: strings.Repeat("5", 64),
		RelayID: binding.RelayID, GenerationID: binding.Generation}}
	op := strings.Repeat("6", 64)
	plan.OperationID = &op
	valid, _ := json.Marshal(plan)
	issuer := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	migration := strings.Repeat("e", 64)
	migrating, _ := json.Marshal(communityDisclosureLaunchPlan{Scope: plan.Scope,
		MigrationOperationID: &migration, IssuerPublicKey: issuer})
	for _, candidate := range []struct {
		name string
		wire string
		want bool
	}{
		{"armed", string(valid), true},
		{"operator migration", string(migrating), true},
		{"migration with genesis", strings.Replace(string(migrating), `"migrationOperationId":`, `"operationId":"`+op+`","migrationOperationId":`, 1), false},
		{"bad issuer", strings.Replace(string(migrating), issuer, "bad", 1), false},
		{"active", strings.Replace(string(valid), `"`+op+`"`, `null`, 1), true},
		{"duplicate", strings.Replace(string(valid), `"operationId":`, `"operationId":null,"operationId":`, 1), false},
		{"other generation", strings.Replace(string(valid), binding.Generation, strings.Repeat("7", 64), 1), false},
		{"other operation", strings.Replace(string(valid), op, "BAD", 1), false},
		{"unknown field", strings.Replace(string(valid), `"scope":`, `"extra":true,"scope":`, 1), false},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			t.Setenv(communityDisclosureLaunchPlanEnv, candidate.wire)
			parsed, present, err := configuredCommunityDisclosureLaunchPlan(binding)
			if !present || (err == nil) != candidate.want || candidate.want && parsed.Scope != plan.Scope {
				t.Fatalf("plan parsed=%+v present=%v err=%v", parsed, present, err)
			}
		})
	}
}

func TestLinuxCapacityDisclosureOwnerKeepsOrdinaryRelayWithoutExactPlan(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("3", 32)}
	for _, candidate := range []struct {
		name string
		wire string
	}{
		{name: "missing"},
		{name: "wrong generation", wire: `{"scope":{"project":"pawtalk-123456789abc","serverId":"` +
			fixture.runtime.serverID + `","cutoverDigest":"` + fixture.runtime.cutoverDigest +
			`","relayId":"` + fixture.scope.RelayID + `","generationId":"` + strings.Repeat("7", 64) + `"}}`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			t.Setenv(communityDisclosureLaunchPlanEnv, candidate.wire)
			var serving atomic.Bool
			serving.Store(true)
			probe := &communityDisclosureGuardProbe{live: serving.Load}
			handler := &relayMailboxHTTPHandler{}
			released := false
			calledHost := false
			got, release, err := attachLinuxCommunityDisclosure(t.Context(), fixture.runtime.store,
				binding, [32]byte{}, func(context.Context, []byte) ([]byte, error) {
					calledHost = true
					return nil, nil
				}, handler, func() { released = true }, &serving, probe)
			if err != nil || got != handler || release == nil || calledHost ||
				got.mailbox.communityDisclosureProbe != probe {
				t.Fatalf("optional disclosure changed ordinary owner: handler=%p err=%v host=%v", got, err, calledHost)
			}
			release()
			if !released || serving.Load() {
				t.Fatal("ordinary owner release did not close the disclosure probe")
			}
		})
	}
}

func TestLinuxCommunityDisclosureGuardPrecedesCapacityOwnerAttach(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: fixture.gate.project, RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("3", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: binding.RelayID, GenerationID: binding.Generation}
	operation := strings.Repeat("d", 64)
	public := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	plan, err := json.Marshal(communityDisclosureLaunchPlan{Scope: scope, OperationID: &operation,
		IssuerPublicKey: public})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(communityDisclosureLaunchPlanEnv, string(plan))
	var secret [32]byte
	secret[0] = 9
	var actions []string
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Request relayCommunityHostRequest `json:"request"`
		}
		if err := json.Unmarshal(wire, &envelope); err != nil {
			return nil, err
		}
		request := envelope.Request
		mac, err := request.mac(secret, true)
		if err != nil {
			return nil, err
		}
		actions = append(actions, request.Action)
		return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: request.Action,
			Nonce: request.Nonce, MAC: hex.EncodeToString(mac)})
	}
	var live atomic.Bool
	live.Store(true)
	lifecycle := newManagedRelayLifecycleHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	probe := &communityDisclosureGuardProbe{live: live.Load,
		closeCapacityAdmission: lifecycle.closeManagedAdmissionForAuthorityTransition}
	attach, closeGuard := startLinuxCommunityDisclosureGuard(t.Context(), fixture.runtime.store,
		binding, secret, exchange, probe)
	if attach == nil || closeGuard == nil || len(actions) == 0 {
		t.Fatalf("B38 genesis was not completed before capacity owner: actions=%v", actions)
	}
	if probe.guard == nil || probe.guard.closeCapacityAdmission == nil {
		t.Fatal("managed B38 guard did not receive capacity admission latch")
	}
	// The guard is installed before OPEN. A later mutation closes the exact
	// shared lifecycle even if the driver has not polled Host F yet.
	lifecycle.mu.Lock()
	lifecycle.active = &relayLifecycleInstance{handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), drained: make(chan struct{}), released: make(chan struct{})}
	lifecycle.managedClosed = false
	lifecycle.managedAction = "OPEN"
	lifecycle.mu.Unlock()
	probe.guard.closeCapacityAdmission()
	response := httptest.NewRecorder()
	lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, relayCapabilityPath, nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("old managed OPEN remained available after B38 guard latch: %d", response.Code)
	}
	read := func() relayCommunityAuthorityHead {
		tx, err := fixture.runtime.store.db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		head, err := readCommunityDisclosureHead(t.Context(), tx, scope, true)
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	genesis := read()
	if genesis.Sequence != 1 || genesis.OperationID != operation {
		t.Fatalf("wrong pre-OPEN genesis: %+v", genesis)
	}
	before := len(actions)
	handler := &relayMailboxHTTPHandler{mailbox: relayDeviceMailbox{gate: fixture.gate}}
	attach(handler)
	if read() != genesis || len(actions) != before ||
		(handler.mailbox.commonCommunityHostObserve != nil) != relayStockCommonCommunityNativeQualified {
		t.Fatal("mailbox issuer attach advanced Host authority or missed qualified issuer")
	}
	closeGuard()
	if len(actions) != before+1 || actions[len(actions)-1] != "endRuntime" {
		t.Fatalf("B38 runtime did not close after owner: %v", actions)
	}
	// An ordinary capacity owner restart reopens the existing B38 head. It
	// must not replay genesis or advance F simply to attach another mailbox.
	attachAgain, closeAgain := startLinuxCommunityDisclosureGuard(t.Context(), fixture.runtime.store,
		binding, secret, exchange, probe)
	if attachAgain == nil || closeAgain == nil || read() != genesis {
		t.Fatal("B38 guard did not reopen its exact existing head")
	}
	before = len(actions)
	attachAgain(&relayMailboxHTTPHandler{mailbox: relayDeviceMailbox{gate: fixture.gate}})
	if read() != genesis || len(actions) != before {
		t.Fatal("second mailbox issuer attach changed B38 authority")
	}
	closeAgain()
}
