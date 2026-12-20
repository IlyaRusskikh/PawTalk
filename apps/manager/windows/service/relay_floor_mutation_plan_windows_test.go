//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsRelayNativeFloorPlanNewAndExactRetry(t *testing.T) {
	before := testWindowsFloorRaw()
	_, binding, secret := fixtureWindowsRelayNativeTransition(t)
	wire, _, _ := fixtureWindowsRelayNativeTransition(t)
	verified, err := verifyWindowsRelayNativeTransition(wire, binding, secret, 2000)
	if err != nil {
		t.Fatal(err)
	}
	after, err := relayfloor.Plan(before, verified.command)
	if err != nil {
		t.Fatal(err)
	}
	baseline := windowsRelayFloorLineageRecord{Phase: "BASELINE"}
	intent := windowsRelayFloorLineageRecord{Phase: "INTENT", Operation: verified.operation,
		BeforeRaw: before, AfterRaw: after, Command: &verified.command}
	applied := windowsRelayFloorLineageRecord{Phase: "APPLIED", Operation: verified.operation}
	for _, variant := range []struct {
		name     string
		snapshot windowsRelayFloorSnapshot
	}{
		{"new", windowsRelayFloorSnapshot{raw: before, records: []windowsRelayFloorLineageRecord{baseline}, state: windowsRelayFloorClean}},
		{"intent before", windowsRelayFloorSnapshot{raw: before, records: []windowsRelayFloorLineageRecord{baseline, intent}, state: windowsRelayFloorIntentBefore}},
		{"intent after", windowsRelayFloorSnapshot{raw: after, records: []windowsRelayFloorLineageRecord{baseline, intent}, state: windowsRelayFloorIntentAfter}},
		{"applied", windowsRelayFloorSnapshot{raw: after, records: []windowsRelayFloorLineageRecord{baseline, intent, applied}, state: windowsRelayFloorClean}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			plan, err := planWindowsRelayNativeFloorRequest(verified, variant.snapshot)
			if err != nil || !plan.write || plan.beforeHash != sha256.Sum256(before) || !bytes.Equal(plan.afterRaw, after) {
				t.Fatalf("valid plan rejected: %+v, %v", plan, err)
			}
		})
	}
	changed := verified
	changed.command.Successor.Digest = "0000000000000000000000000000000000000000000000000000000000000000"
	for _, variant := range []struct {
		name     string
		request  windowsRelayVerifiedTransition
		snapshot windowsRelayFloorSnapshot
	}{
		{"foreign command", changed, windowsRelayFloorSnapshot{raw: after, records: []windowsRelayFloorLineageRecord{baseline, intent, applied}, state: windowsRelayFloorClean}},
		{"rolled back applied F", verified, windowsRelayFloorSnapshot{raw: before, records: []windowsRelayFloorLineageRecord{baseline, intent, applied}, state: windowsRelayFloorClean}},
		{"foreign intent", changed, windowsRelayFloorSnapshot{raw: before, records: []windowsRelayFloorLineageRecord{baseline, intent}, state: windowsRelayFloorIntentBefore}},
		{"missing lineage", verified, windowsRelayFloorSnapshot{raw: before, state: windowsRelayFloorClean}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			if _, err := planWindowsRelayNativeFloorRequest(variant.request, variant.snapshot); err == nil {
				t.Fatal("foreign or rolled-back native F accepted")
			}
		})
	}
}

func TestWindowsRelayNativeGenesisSpendAndObservation(t *testing.T) {
	dir, plaintext, _ := fixtureWindowsRelayHostKey(t, "", "")
	var key [32]byte
	copy(key[:], plaintext)
	before := []byte(strings.Replace(string(testWindowsFloorRaw()), `"pending":null}}`, `"pending":null,"genesisAvailable":true}}`, 1))
	if err := dir.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
		func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
		t.Fatal(err)
	}
	_, binding, secret := fixtureWindowsRelayNativeTransition(t)
	request := map[string]any{
		"project": binding.Project, "relayId": binding.RelayID, "generation": binding.Generation,
		"runtimeId": binding.RuntimeID, "nonce": strings.Repeat("2", 64),
		"head":       map[string]any{"revision": 1, "operation": strings.Repeat("b", 64), "digest": strings.Repeat("c", 64)},
		"issuedAtMs": 1000, "expiresAtMs": 5000,
		"mac": "42b1e691ee00f5ac8a0b0d34a337e5f4497b8a27c9a92925c808b4a268f21829",
	}
	wire, err := json.Marshal(map[string]any{"operation": "genesis", "request": request})
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := verifyWindowsRelayNativeHeadRequest(wire, binding, secret, 2000)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := dir.readVerifiedSnapshot(key)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planWindowsRelayNativeFloorRequest(genesis, snapshot)
	if err != nil || !plan.write {
		t.Fatalf("genesis spend denied: %v", err)
	}
	if err := dir.applyLifecycle(genesis.operation, genesis.command, key); err != nil {
		t.Fatal(err)
	}
	spent, err := dir.readVerifiedSnapshot(key)
	if err != nil || !bytes.Equal(spent.raw, plan.afterRaw) {
		t.Fatalf("genesis spend not durable: %v", err)
	}
	retry, err := planWindowsRelayNativeFloorRequest(genesis, spent)
	if err != nil || !bytes.Equal(retry.afterRaw, spent.raw) {
		t.Fatalf("exact genesis retry differed from spent F: %v", err)
	}
	count := len(spent.records)
	if err := dir.applyLifecycle(genesis.operation, genesis.command, key); err != nil {
		t.Fatal(err)
	}
	if again, err := dir.readVerifiedSnapshot(key); err != nil || len(again.records) != count {
		t.Fatalf("exact genesis retry spent twice: %v", err)
	}
	request["mac"] = "affb588f115408e8900de50396a34377574a9002a9644f42cb54779ea947877e"
	wire, err = json.Marshal(map[string]any{"operation": "observe", "request": request})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := verifyWindowsRelayNativeHeadRequest(wire, binding, secret, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if observation, err := planWindowsRelayNativeFloorRequest(observed, spent); err != nil || observation.write {
		t.Fatalf("post-genesis observation rejected: %v", err)
	}
}

func TestWindowsRelayNativeGenesisBaselineIsNarrow(t *testing.T) {
	valid := strings.Replace(string(testWindowsFloorRaw()), `"pending":null}}`, `"pending":null,"genesisAvailable":true}}`, 1)
	if !validWindowsRelayFloorBaseline([]byte(valid), testWindowsFloorOperation) {
		t.Fatal("exact unspent genesis baseline denied")
	}
	for _, variant := range []string{
		strings.Replace(valid, `"genesisAvailable":true`, `"genesisAvailable":false`, 1),
		strings.Replace(valid, `"genesisAvailable":true`, `"genesisAvailable":true,"quarantined":true`, 1),
		strings.Replace(valid, `"revision":1`, `"revision":2`, 1),
		strings.Replace(valid, `"pending":null`, `"pending":{"revision":2,"operation":"`+strings.Repeat("e", 64)+`","digest":"`+strings.Repeat("f", 64)+`"}`, 1),
	} {
		if validWindowsRelayFloorBaseline([]byte(variant), testWindowsFloorOperation) {
			t.Fatal("unsafe genesis baseline accepted")
		}
	}
}

func TestWindowsRelayPromotedDenyPolicyFloorIsCutoverBaseline(t *testing.T) {
	valid := strings.Replace(string(testWindowsFloorRaw()), `"minimumProtocol":2`, `"minimumProtocol":3`, 1)
	if !validWindowsRelayFloorBaseline([]byte(valid), testWindowsFloorOperation) {
		t.Fatal("clean v3 floor denied as a native cutover baseline")
	}
}

func TestWindowsRelayNativeObservationRequiresCommittedCleanHead(t *testing.T) {
	before := testWindowsFloorRaw()
	floor, err := relayfloor.Decode(before)
	if err != nil {
		t.Fatal(err)
	}
	verified := windowsRelayVerifiedTransition{command: relayfloor.Command{Project: floor.Project,
		RelayID: floor.Authority.RelayID, Generation: floor.Authority.Generation, Head: floor.Authority.Committed}}
	snapshot := windowsRelayFloorSnapshot{raw: before,
		records: []windowsRelayFloorLineageRecord{{Phase: "BASELINE"}}, state: windowsRelayFloorClean}
	plan, err := planWindowsRelayNativeFloorRequest(verified, snapshot)
	if err != nil || plan.write || plan.beforeHash != sha256.Sum256(before) {
		t.Fatalf("valid observation rejected: %+v, %v", plan, err)
	}
	verified.command.Head.Digest = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := planWindowsRelayNativeFloorRequest(verified, snapshot); err == nil {
		t.Fatal("foreign observation head accepted")
	}
}

func TestWindowsRelayNativeSignedRequestDurableFAndExactRetry(t *testing.T) {
	dir, plaintext, _ := fixtureWindowsRelayHostKey(t, "", "")
	var key [32]byte
	copy(key[:], plaintext)
	before := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
		func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
		t.Fatal(err)
	}
	wire, binding, secret := fixtureWindowsRelayNativeTransition(t)
	verified, err := verifyWindowsRelayNativeTransition(wire, binding, secret, 2000)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := dir.readVerifiedSnapshot(key)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planWindowsRelayNativeFloorRequest(verified, initial)
	if err != nil || !plan.write || plan.beforeHash != sha256.Sum256(before) {
		t.Fatalf("initial signed request plan: %v", err)
	}
	if err := dir.applyLifecycle(verified.operation, verified.command, key); err != nil {
		t.Fatal(err)
	}
	committed, err := dir.readVerifiedSnapshot(key)
	if err != nil || committed.state != windowsRelayFloorClean || !bytes.Equal(committed.raw, plan.afterRaw) {
		t.Fatalf("durable native F differs from signed plan: %v", err)
	}
	count := len(committed.records)
	retry, err := planWindowsRelayNativeFloorRequest(verified, committed)
	if err != nil || retry.beforeHash != plan.beforeHash || !bytes.Equal(retry.afterRaw, plan.afterRaw) {
		t.Fatalf("exact retry plan changed: %v", err)
	}
	if err := dir.applyLifecycle(verified.operation, verified.command, key); err != nil {
		t.Fatal(err)
	}
	again, err := dir.readVerifiedSnapshot(key)
	if err != nil || len(again.records) != count || !bytes.Equal(again.raw, committed.raw) {
		t.Fatalf("exact retry changed F or lineage: %v", err)
	}
	finalWire := strings.Replace(string(wire), `"action":"prepare"`, `"action":"finalize"`, 1)
	finalWire = strings.Replace(finalWire, strings.Repeat("2", 64), strings.Repeat("3", 64), 1)
	finalWire = strings.Replace(finalWire,
		"c0ccffed4bc9dc7e83a1bf1f84de2247af863bedfdfb5c1f3ac41a50a4eb0ee7",
		"ed4ad3d208d007d4da1d2e72d85a06743dd5cfaa70e3cbd2d818806eccf515b0", 1)
	finalize, err := verifyWindowsRelayNativeTransition([]byte(finalWire), binding, secret, 2000)
	if err != nil || finalize.command.Kind != relayfloor.Finalize {
		t.Fatalf("signed finalize rejected: %v", err)
	}
	finalPlan, err := planWindowsRelayNativeFloorRequest(finalize, again)
	if err != nil || !finalPlan.write {
		t.Fatalf("finalize plan rejected: %v", err)
	}
	if err := dir.applyLifecycle(finalize.operation, finalize.command, key); err != nil {
		t.Fatal(err)
	}
	final, err := dir.readVerifiedSnapshot(key)
	if err != nil || !bytes.Equal(final.raw, finalPlan.afterRaw) {
		t.Fatalf("finalize F not durably recorded: %v", err)
	}
}
