package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayOperationsBoundedWindowAndTypedPrivateCounters(t *testing.T) {
	initial := time.UnixMilli(121000)
	now := initial
	clock := func() time.Time { return now }
	gate := &relayAuthorityGate{clock: clock, operations: newRelayOperations(initial)}
	gate.recordOperation(relayOperationStarted, 1)
	gate.recordOperationError(fmt.Errorf("synthetic-secret: %w", errRelayRequestRate), true)
	gate.recordOperationError(fmt.Errorf("synthetic-token: %w", relaypolicy.ErrProfileLimit), false)
	gate.recordOperationError(fmt.Errorf("synthetic-unknown-error"), true)
	gate.recordOperation(relayOperationGrantRevoked, relayHostSafeInteger)
	gate.recordOperation(relayOperationGrantRevoked, 2)
	now = time.UnixMilli(180000)
	gate.recordOperation(relayOperationIngressRecovered, 1)
	snapshot, ok := gate.operations.snapshot(clock, relayRuntimeStatus{ObservedAtMS: now.UnixMilli()})
	if !ok || snapshot.CoverageStartedAtMS != initial.UnixMilli() || snapshot.EarlierWindowsUnavailable || len(snapshot.Windows) != 2 ||
		!snapshot.Windows[0].Partial || !snapshot.Windows[1].Partial || snapshot.Windows[0].StartMS != 120000 ||
		snapshot.Windows[0].Counts["authRateDenied"] != 1 || snapshot.Windows[0].Counts["quotaDenied"] != 1 ||
		snapshot.Windows[0].Counts["grantRevoked"] != relayHostSafeInteger || snapshot.Windows[1].Counts["ingressRecovered"] != 1 {
		t.Fatalf("unexpected first and partial windows: %+v", snapshot)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil || len(encoded) > relayRuntimeStatusLimit || strings.Contains(string(encoded), "synthetic-") {
		t.Fatal("operational counters leaked error input or exceeded the private frame", err)
	}
	now = time.UnixMilli(240000)
	snapshot, ok = gate.operations.snapshot(clock, relayRuntimeStatus{ObservedAtMS: now.UnixMilli()})
	if !ok || !snapshot.EarlierWindowsUnavailable || len(snapshot.Windows) != 2 || snapshot.Windows[0].Partial || !snapshot.Windows[1].Partial ||
		snapshot.Windows[0].StartMS != 180000 || snapshot.Windows[0].Counts["ingressRecovered"] != 1 {
		t.Fatalf("unexpected rotation: %+v", snapshot)
	}
	now = time.UnixMilli(230000)
	gate.recordOperation(relayOperationAuthDenied, 1)
	if _, ok := gate.operations.snapshot(clock, relayRuntimeStatus{ObservedAtMS: now.UnixMilli()}); ok {
		t.Fatal("rollback produced a plausible-looking observation")
	}
	now = time.UnixMilli(300000)
	snapshot, ok = gate.operations.snapshot(clock, relayRuntimeStatus{ObservedAtMS: now.UnixMilli()})
	if !ok || len(snapshot.Windows) != 2 || !snapshot.Windows[0].Partial || snapshot.Windows[0].Counts["authDenied"] != 0 {
		t.Fatalf("rollback did not mark the bounded window incomplete: %+v", snapshot)
	}
	now = time.UnixMilli(600000)
	snapshot, ok = gate.operations.snapshot(clock, relayRuntimeStatus{ObservedAtMS: now.UnixMilli()})
	if !ok || len(snapshot.Windows) != 1 || !snapshot.EarlierWindowsUnavailable || snapshot.Windows[0].StartMS != 600000 {
		t.Fatalf("skipped windows were synthesized: %+v", snapshot)
	}
	gate.operations.mu.Lock()
	_, ok = gate.operations.snapshot(clock, relayRuntimeStatus{})
	gate.operations.mu.Unlock()
	if ok {
		t.Fatal("contended capture reported a partial read")
	}
}
