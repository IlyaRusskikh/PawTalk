//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestClosedInstalledBrokerBootstrapPinsBothBudgetsThroughHostV3(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	if err := store.createRelayCapacityProjectionTable(ctx); err != nil {
		t.Fatal(err)
	}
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
	base.trackGrantActivity = true
	base.grantInactivity = &relayGrantInactivityPolicy{idle: time.Hour, drain: time.Hour}
	base.queue.DeviceBrokerBudget = &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 32,
		MaxBytes: 1 << 20, PayloadOverheadBytes: relayBrokerMinPayloadCharge,
		MarkerBytes: relayBrokerMinMarkerCharge}
	brokerDir := t.TempDir()
	base.openEmbeddedPayload = func(relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
		return standaloneRelayEmbeddedPayload{brokerDir: brokerDir,
			close: func() {}}, nil
	}
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, binding, secret, fixture.host, base); err == nil {
		t.Fatal("legacy Host was allowed to pin installed broker budgets")
	}
	if head.Revision != fixture.initial.Revision || transitions != 0 {
		t.Fatal("rejected legacy Host changed F")
	}
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, binding, secret, transport, base); err != nil {
		t.Fatal(err)
	}
	if head.Revision != fixture.initial.Revision+2 || transitions != 4 {
		t.Fatalf("broker budgets and inactivity coverage did not commit through Host v3: %+v, %d", head, transitions)
	}
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, binding, secret, transport, base); err != nil {
		t.Fatalf("exact pinned bootstrap was not idempotent: %v", err)
	}
	if transitions != 4 {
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
	coverage, err := readRelayInactivityCoverage(ctx, check, fixture.scope)
	if err != nil || coverage.runtime != binding.RuntimeID || coverage.clean {
		t.Fatalf("closed bootstrap did not retain the exact runtime coverage: %+v, %v", coverage, err)
	}
	if err := check.Commit(); err != nil {
		t.Fatal(err)
	}
	newRuntime := binding
	newRuntime.RuntimeID = strings.Repeat("9", 32)
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, newRuntime, secret, transport, base); err == nil {
		t.Fatal("empty local S/C after a crash was treated as proof of absent Host policy")
	}
	if transitions != 4 {
		t.Fatal("restart advanced F after budgets had already been pinned")
	}
	commandRaw, _ := json.Marshal(map[string]any{
		"wireVersion": "1", "commandRevision": "1", "operationID": strings.Repeat("3", 64),
		"desiredState": "DRAIN", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "hostAuthorityHead": head.Digest,
		"relayID": fixture.scope.RelayID, "relayGeneration": fixture.scope.GenerationID,
		"capacityRevision": "1", "policyDigest": strings.Repeat("6", 64),
		"runtimeInstanceID": strings.Repeat("7", 64), "sessionNonce": strings.Repeat("8", 64),
	})
	projectionRaw, _ := json.Marshal(map[string]any{
		"schemaVersion": "1", "hostAuthorityID": strings.Repeat("4", 64),
		"authorityEpoch": strings.Repeat("5", 64), "relayID": fixture.scope.RelayID,
		"relayGeneration": fixture.scope.GenerationID, "capacityRevision": "1",
		"policyDigest": strings.Repeat("6", 64), "capacityHeadDigest": strings.Repeat("a", 64),
	})
	if err := store.commitRelayCapacityProjection(ctx, projectionRaw, commandRaw, nil); err != nil {
		t.Fatal(err)
	}
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, newRuntime, secret, transport, base); err != nil {
		t.Fatalf("closed restart could not inspect pinned budgets: %v", err)
	}
	if transitions != 4 {
		t.Fatal("existing policy was silently rebound to a new runtime")
	}
}
