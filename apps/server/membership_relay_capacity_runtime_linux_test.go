//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayCapacityRuntimeIDsMatchHostVector(t *testing.T) {
	binding := relayHostBinding{Project: "pawtalk-111111111111", RelayID: strings.Repeat("2", 64),
		Generation: strings.Repeat("3", 64), RuntimeID: strings.Repeat("4", 32)}
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	runtime, session, err := relayCapacityRuntimeIDs(binding, key)
	if err != nil || runtime != "829eaf5677e1cacd4feb16bc0a1df35dd7426e44eb05c48d9b83f7be9cb59415" ||
		session != "09fd5542ef0337276c2b7e600e86f41c74d1826781e1673ddcf7cf2139bc0c69" {
		t.Fatalf("Go/Host runtime derivation disagrees: %q, %q, %v", runtime, session, err)
	}
	key[0]++
	rotated, rotatedSession, err := relayCapacityRuntimeIDs(binding, key)
	if err != nil || rotated != runtime || rotatedSession == session {
		t.Fatal("transport-key rotation failed to isolate session nonce")
	}
	binding.RuntimeID = strings.Repeat("5", 32)
	other, _, err := relayCapacityRuntimeIDs(binding, key)
	if err != nil || other == runtime {
		t.Fatal("new Compose process reused old runtime instance")
	}
	if _, _, err := relayCapacityRuntimeIDs(binding, [32]byte{}); err == nil {
		t.Fatal("missing Host transport key accepted")
	}
}

func TestInstalledCapacityStarterKeepsOrdinaryRelayClosedWithoutExactHostMount(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-111111111111", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("4", 32)}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(relayStartupBindingEnv, string(raw))
	t.Setenv(relayStartupGenesisEnv, "")
	room := t.TempDir()
	policy := standaloneRelayPolicy{embeddedBroker: true, queue: relaypolicy.FriendRequestQueueLimits{
		DeviceBrokerBudget: &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 2, MaxBytes: 4096}}}
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	stop, err := installedRelayCapacityStarter(policy)(t.Context(), fixture.runtime, lifecycle, room)
	if stop != nil || err == nil || lifecycle.active != nil {
		t.Fatalf("unqualified installed Host opened Relay: stop %v, error %v", stop != nil, err)
	}
	if _, err := os.Stat(filepath.Join(room, relayPayloadDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unqualified Host touched Relay payload: %v", err)
	}
}

func TestOrdinaryLinuxCapacityOptionsFailClosedWithoutHostPlan(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-111111111111", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("4", 32)}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(relayStartupBindingEnv, string(raw))
	t.Setenv(relayStartupGenesisEnv, "")
	options := ordinaryStandaloneRuntimeOptions(fixture.runtime, t.TempDir(), nil)
	if options.bootstrapBrokerPolicy != nil || options.startManagedCapacity != nil || options.requireRelay {
		t.Fatal("ordinary startup selected a Relay from a binding without the exact Host plan")
	}
	owner := standaloneRelayOwner(func(context.Context, *membershipStore, string) (*relayMailboxHTTPHandler, func(), error) {
		return nil, nil, errRelayHostObservationDenied
	})
	options = ordinaryStandaloneRuntimeOptions(fixture.runtime, t.TempDir(), owner)
	if options.bootstrapBrokerPolicy != nil || options.startManagedCapacity != nil {
		t.Fatal("temporary or explicit owner was replaced by installed capacity")
	}
}

func TestOrdinaryCapacityObservationDoesNotCreateFirstProjection(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-111111111111", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("4", 32)}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(relayStartupBindingEnv, string(raw))
	if _, err := readRelayCapacityObservation(t.Context(), fixture.runtime.store,
		relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}); err == nil {
		t.Fatal("missing S/C schema appeared qualified to ordinary observation")
	}
	stop := startStandaloneRelayCapacityObservation(t.Context(), fixture.runtime.store)
	stop()
	var count int
	if err := fixture.runtime.store.db.QueryRowContext(t.Context(),
		`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='relay_capacity_projection'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("ordinary observation created unqualified capacity schema: count %d, %v", count, err)
	}
}

func TestInstalledCapacityObservationPolicyWithoutHostMountStaysClosed(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding := relayHostBinding{Project: "pawtalk-111111111111", RelayID: fixture.scope.RelayID,
		Generation: fixture.scope.GenerationID, RuntimeID: strings.Repeat("4", 32)}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(relayStartupBindingEnv, string(raw))
	room := t.TempDir()
	policy := standaloneConsentFixturePolicy()
	policy.embeddedBroker = true
	policy.queue.DeviceBrokerBudget = &relaypolicy.DeviceMailboxBrokerBudget{MaxRecords: 8,
		MaxBytes: 4096, PayloadOverheadBytes: relayBrokerMinPayloadCharge,
		MarkerBytes: relayBrokerMinMarkerCharge}
	stop := startStandaloneRelayCapacityObservationWithPolicy(t.Context(), fixture.runtime.store, room, &policy)
	stop()
	if _, err := os.Stat(filepath.Join(room, relayPayloadDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unqualified observation opened broker storage: %v", err)
	}
	var count int
	if err := fixture.runtime.store.db.QueryRowContext(t.Context(),
		`SELECT count(*) FROM relay_device_mailbox_broker_budget WHERE relay_id=? AND generation_id=?`,
		fixture.scope.RelayID, fixture.scope.GenerationID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unqualified observation pinned broker budgets: %d, %v", count, err)
	}
}
