//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

// This synthetic Host-v3 fixture exercises the closed budget transition and
// Server observation boundary. It is not an installed Compose mount or a
// Host-witnessed S/C schema/first-policy transition.
func TestClosedOrdinaryObservationBudgetBootstrapThroughHostV3(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaypolicy.EnsureProfileBanSchema(ctx, tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	readPolicyDigest := func() string {
		t.Helper()
		tx, err := store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		_, digest, err := readRelayDenyPolicyRows(ctx, tx, relayStartupMaxAuthorityRows)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	head, policyDigest := fixture.initial, readPolicyDigest()
	secret := fixture.gate.secret
	binding := fixture.gate.runtime.hostBinding(fixture.gate.project)
	transitions := 0
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string          `json:"operation"`
			Request   json.RawMessage `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil {
			return nil, errRelayDenyPolicyWire
		}
		switch envelope.Operation {
		case relayDenyPolicyDiscovery:
			var request struct {
				relayDenyPolicyRequest
				Head relayHostAuthorityHead `json:"head"`
			}
			if json.Unmarshal(envelope.Request, &request) != nil || request.Head != head {
				return nil, errRelayDenyPolicyWire
			}
			fields := appendRelayDenyHead(request.relayDenyPolicyRequest.fields(), head)
			mac, err := relayDenyPolicyMAC(secret, envelope.Operation, "response",
				append(fields, "available", policyDigest))
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"version": 1, "status": "available",
				"policyDigest": policyDigest, "mac": hex.EncodeToString(mac)})
		case relayDenyPolicyTransition:
			var request relayDenyPolicyTransitionRequest
			if json.Unmarshal(envelope.Request, &request) != nil || request.Predecessor != head {
				return nil, errRelayDenyPolicyWire
			}
			fields := append(request.relayDenyPolicyRequest.fields(), request.PolicyDigest, request.Action)
			fields = appendRelayDenyHead(fields, request.Predecessor)
			fields = appendRelayDenyHead(fields, request.Successor)
			change, err := request.Change.fields()
			if err != nil {
				return nil, err
			}
			fields = append(fields, change...)
			status := "prepared"
			if request.Action == relayHostFinalize {
				status = "finalized"
				head, policyDigest = request.Successor, request.PolicyDigest
			}
			transitions++
			mac, err := relayDenyPolicyMAC(secret, envelope.Operation, "response", append(fields, status))
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]any{"version": 1, "status": status, "mac": hex.EncodeToString(mac)})
		}
		return nil, errRelayDenyPolicyWire
	}
	transport := relayDenyPolicyTestHost{exchange: exchange}
	base := standaloneConsentFixturePolicy()
	base.embeddedBroker = true
	base.queue.DeviceBrokerBudget = &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 32,
		MaxBytes: 1 << 20, PayloadOverheadBytes: relayBrokerMinPayloadCharge,
		MarkerBytes: relayBrokerMinMarkerCharge}
	brokerDir := t.TempDir()
	base.openEmbeddedPayload = func(relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
		return standaloneRelayEmbeddedPayload{brokerDir: brokerDir,
			close: func() {}}, nil
	}
	lifecycle := newManagedRelayLifecycleHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, binding, secret, fixture.host, base); err == nil {
		t.Fatal("legacy Host was allowed to pin installed broker budgets")
	}
	if head.Revision != fixture.initial.Revision || transitions != 0 {
		t.Fatal("rejected legacy Host changed F")
	}
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, binding, secret, transport, base); err != nil {
		t.Fatal(err)
	}
	if head.Revision != fixture.initial.Revision+1 || transitions != 2 {
		t.Fatalf("broker budgets did not commit through Host v3: %+v, %d", head, transitions)
	}
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, binding, secret, transport, base); err != nil {
		t.Fatalf("exact pinned bootstrap was not idempotent: %v", err)
	}
	if transitions != 2 {
		t.Fatal("repeat bootstrap advanced F")
	}
	check, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Rollback()
	observed, err := readRelayCapacityBrokerBudgetObservation(ctx, check, fixture.scope)
	if err != nil || observed["state"] != "PINNED" {
		t.Fatalf("closed bootstrap did not persist both budgets: %v, %v", observed, err)
	}
	planned, first, err := relayBrokerBudgetPlan(fixture.scope, base)
	if err != nil || first == nil {
		t.Fatalf("broker plan changed: %v", err)
	}
	device := observed["device"].(map[string]any)
	contact := observed["firstContact"].(map[string]any)
	if device["streamID"] != planned.StreamID ||
		device["maxRecords"] != strconv.FormatInt(planned.MaxRecords, 10) ||
		device["maxBytes"] != strconv.FormatInt(planned.MaxBytes, 10) ||
		contact["maxReservations"] != strconv.FormatInt(first.MaxReservations, 10) ||
		contact["maxReservedBytes"] != strconv.FormatInt(first.MaxReservedBytes, 10) {
		t.Fatalf("pinned Server budgets differ from the Host-v3 plan: %v", observed)
	}
	if err := check.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := readRelayCapacityObservation(ctx, store, fixture.scope); err == nil {
		t.Fatal("missing Host-witnessed S/C schema appeared observable")
	}
	if lifecycle.active != nil || !lifecycle.managedClosed {
		t.Fatal("budget bootstrap opened an ordinary Relay handler")
	}
	community := httptest.NewRecorder()
	lifecycle.ServeHTTP(community, httptest.NewRequest(http.MethodGet, "/api/v3/state", nil))
	if community.Code != http.StatusNoContent {
		t.Fatalf("closed budget bootstrap interrupted Community: %d", community.Code)
	}
	committed, err := startupRelayAuthority(store, binding).readStartupHead(ctx)
	if err != nil || committed != head {
		t.Fatalf("Server F did not match Host-v3 budget transition: %+v, %v", committed, err)
	}
}
