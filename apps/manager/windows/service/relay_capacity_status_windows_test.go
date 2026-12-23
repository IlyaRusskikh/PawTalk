//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsRelayCapacityCutoverStatusRetainedMarker(t *testing.T) {
	if got := windowsRelayCapacityPlanRouteReason(8); got != "PLAN_POLICY_UNAVAILABLE" {
		t.Fatalf("Host plan failure stage mislabeled: %s", got)
	}
	root := t.TempDir()
	owner := &windowsRelayResidentOwner{root: root}
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "NO_CUTOVER_ATTEMPT") {
		t.Fatal(got)
	}
	owner.communityPinStage.Store(1)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "COMMUNITY_JOB_UNVERIFIED") {
		t.Fatal(got)
	}
	owner.communityPinStage.Store(16)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "COMMUNITY_JOB_SNAPSHOT_UNVERIFIED") {
		t.Fatal(got)
	}
	owner.communityPinStage.Store(19)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "COMMUNITY_PLAN_WORKER_UNVERIFIED") {
		t.Fatal(got)
	}
	owner.communityPinStage.Store(36)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "COMMUNITY_PLAN_EXEC_UNVERIFIED") {
		t.Fatal(got)
	}
	owner.communityPinLastFailed.Store(41)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "COMMUNITY_PLAN_EXIT_UNVERIFIED") {
		t.Fatal(got)
	}
	owner.communityPinLastFailed.Store(0)
	owner.communityPinExitReason.Store(6)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, `"pinExitReason":6`) {
		t.Fatal(got)
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	if err := os.MkdirAll(control, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(control, windowsRelayCapacityOperatorIntentFile), []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "OPERATOR_REQUESTED_RELAY_CLOSED") {
		t.Fatal(got)
	}
	owner.capacityPrepareFailed.Store(26)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, `"lastFailure":"OPERATOR_INTENT_FILE_WRITTEN"`) {
		t.Fatal(got)
	}
	if err := os.WriteFile(filepath.Join(control, windowsRelayHostCutoverFilename), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "RELAY_CUTOVER_INCOMPLETE") {
		t.Fatal(got)
	}
	owner.capacityCutoverStatus.Store(windowsRelayCutoverStopUnverified)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, "RELAY_OLD_SERVER_STOP_UNVERIFIED") {
		t.Fatal(got)
	}
	owner.capacityCutoverStatus.Store(windowsRelayCutoverCommunityRunning)
	owner.capacityContinueFailed.Store(2)
	owner.capacityQuiesceFailed.Store(21)
	owner.capacitySelectFailed.Store(5)
	owner.readyRecoveryStage.Store(12)
	if got := string(owner.capacityCutoverObservation(context.Background())); !strings.Contains(got, `"lastFailure":"CONTINUE_NATIVE_PIN_UNAVAILABLE"`) ||
		!strings.Contains(got, `"quiesceFailure":"QUIESCE_FLOOR_AUTHORITY_UNVERIFIED"`) ||
		!strings.Contains(got, `"selectFailure":"SELECT_FRESH_OBSERVATION_UNVERIFIED"`) ||
		!strings.Contains(got, `"nativePinned":false`) ||
		!strings.Contains(got, `"readyRecoveryStage":12`) {
		t.Fatal(got)
	}
}
