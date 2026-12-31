//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsRelayMigrationHostOperationsAreStableAndSeparated(t *testing.T) {
	marker := testWindowsRelayMigrationMarker(windowsRelayPreacceptMigration)
	prepare, err := windowsRelayMigrationHostOperation(marker, "prepare")
	if err != nil || len(prepare) != 32 {
		t.Fatalf("prepare operation: %q, %v", prepare, err)
	}
	again, err := windowsRelayMigrationHostOperation(marker, "prepare")
	if err != nil || prepare != again {
		t.Fatal("exact retry changed Host operation")
	}
	advance, err := windowsRelayMigrationHostOperation(marker, "advance")
	if err != nil || advance == prepare {
		t.Fatal("advance shares prepare operation")
	}
	marker.Kind = windowsRelayDecisionMigration
	other, err := windowsRelayMigrationHostOperation(marker, "prepare")
	if err != nil || other == prepare {
		t.Fatal("v4-to-v5 operation overlaps v3-to-v4")
	}
	marker.Successor.Digest = strings.Repeat("9", 64)
	changed, err := windowsRelayMigrationHostOperation(marker, "prepare")
	if err != nil || changed == other {
		t.Fatal("changed successor retained Host operation")
	}
	if _, err := windowsRelayMigrationHostOperation(marker, "finalize"); err == nil {
		t.Fatal("unknown Host phase accepted")
	}
}

func TestWindowsRelayMigrationExpectedRawHashRejectsDifferentIntent(t *testing.T) {
	marker := testWindowsRelayMigrationMarker(windowsRelayPreacceptMigration)
	operation, err := windowsRelayMigrationHostOperation(marker, "prepare")
	if err != nil {
		t.Fatal(err)
	}
	command := relayfloor.Command{Kind: relayfloor.Prepare, Project: marker.Project,
		RelayID: marker.RelayID, Generation: marker.Generation,
		Head:      windowsRelayMigrationFloorHead(marker.Predecessor),
		Successor: windowsRelayMigrationFloorHead(marker.Successor)}
	before := []byte(`{"before":1}`)
	after := []byte(`{"after":1}`)
	intent := windowsRelayFloorLineageRecord{Phase: "INTENT", Operation: operation,
		Command: &command, BeforeRaw: before, AfterRaw: after}
	for _, state := range []windowsRelayFloorSnapshotState{windowsRelayFloorIntentBefore, windowsRelayFloorIntentAfter} {
		actual, err := windowsRelayMigrationExpectedRawHash(windowsRelayFloorSnapshot{
			raw: before, records: []windowsRelayFloorLineageRecord{intent}, state: state},
			operation, command)
		if err != nil || actual != sha256.Sum256(before) {
			t.Fatalf("intent retry lost original CAS at %d: %v", state, err)
		}
	}
	wrong := command
	wrong.TargetProtocol = 4
	if _, err := windowsRelayMigrationExpectedRawHash(windowsRelayFloorSnapshot{
		raw: after, records: []windowsRelayFloorLineageRecord{intent},
		state: windowsRelayFloorIntentAfter}, operation, wrong); err == nil {
		t.Fatal("different command claimed pending Host intent")
	}
	if _, err := windowsRelayMigrationExpectedRawHash(windowsRelayFloorSnapshot{
		raw: after, records: []windowsRelayFloorLineageRecord{intent},
		state: windowsRelayFloorIntentAfter}, strings.Repeat("f", 32), command); err == nil {
		t.Fatal("different operation claimed pending Host intent")
	}
	applied := windowsRelayFloorLineageRecord{Phase: "APPLIED", Operation: operation}
	actual, err := windowsRelayMigrationExpectedRawHash(windowsRelayFloorSnapshot{
		raw: after, records: []windowsRelayFloorLineageRecord{intent, applied},
		state: windowsRelayFloorClean}, operation, command)
	if err != nil || actual != sha256.Sum256(before) {
		t.Fatalf("lost ACK retry used successor as CAS predecessor: %v", err)
	}
}

func TestWindowsRelayMigrationPolicyPendingIsExact(t *testing.T) {
	marker := testWindowsRelayMigrationMarker(windowsRelayDecisionMigration)
	pending := windowsRelayMigrationPolicyPending(marker)
	if !windowsRelayMigrationSamePolicyPending(pending, marker) {
		t.Fatal("exact staged deny policy rejected")
	}
	parsedHead := map[string]any{"revision": json.Number("7"),
		"operation": marker.Predecessor.Operation, "digest": marker.Predecessor.Digest}
	if !windowsRelayMigrationPolicyMatches(parsedHead, marker.Predecessor) {
		t.Fatal("decoded policy predecessor rejected")
	}
	mutations := []func(map[string]any){
		func(value map[string]any) { value["generation"] = strings.Repeat("f", 64) },
		func(value map[string]any) { value["policyDigest"] = strings.Repeat("f", 64) },
		func(value map[string]any) { value["change"] = map[string]any{"profileId": "foreign"} },
	}
	for _, mutate := range mutations {
		encoded, _ := json.Marshal(pending)
		var copy map[string]any
		_ = json.Unmarshal(encoded, &copy)
		mutate(copy)
		if windowsRelayMigrationSamePolicyPending(copy, marker) {
			t.Fatal("changed staged policy accepted")
		}
	}
	if source, target, ok := windowsRelayMigrationTarget(windowsRelayPreacceptMigration); !ok || source != 3 || target != 4 {
		t.Fatal("preaccept protocol boundary changed")
	}
	if source, target, ok := windowsRelayMigrationTarget(windowsRelayDecisionMigration); !ok || source != 4 || target != 5 {
		t.Fatal("decision protocol boundary changed")
	}
	if source, target, ok := windowsRelayMigrationTarget(windowsRelaySuccessorPrekeyMigration); !ok || source != 5 || target != 6 {
		t.Fatal("successor prekey protocol boundary changed")
	}
}
