//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsRelayCapacityFirstPolicyRequiresProtectedSelection(t *testing.T) {
	lease, identity, schema, journal, owner := testWindowsRelayCapacityCommittedSchema(t)
	h := func(digit string) string { return strings.Repeat(digit, 64) }
	relay, generation := h("a"), h("b")
	base, _, _ := testWindowsRelayCapacityV2Records(t, journal.key, false)
	limits := base["limits"].(map[string]any)
	plan := base["operatorPlan"].(map[string]any)
	streamHash := sha256.Sum256([]byte("pawtalk-mailbox-stream\x00" + relay + "\x00" + generation))
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{
		"streamID":   "PAWTALK_MAILBOX_" + hex.EncodeToString(streamHash[:]),
		"maxRecords": "1000", "maxBytes": "123846400", "payloadOverheadBytes": "512", "markerBytes": "512"},
		"firstContact": map[string]any{"maxEnvelopeBytes": "4096", "maxReservedBytes": "4000000",
			"maxReservations": "100", "maxRetainedReservations": "100", "resolutions": "1"}}
	budgetRaw, _ := json.Marshal(budgets)
	plan["brokerBudgetDigest"] = windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw)
	selected, _ := json.Marshal(map[string]any{"schemaVersion": "2", "relayID": relay,
		"relayGeneration": generation, "limits": limits, "operatorPlan": plan, "brokerBudgets": budgets})
	commit := func(l, p map[string]any, f, drained bool) (string, error) {
		return journal.commitSelectedFirstPolicyAfterDrainedLocked(lease, identity, schema,
			relay, generation, "1", h("7"), h("3"), h("6"), l, p,
			func(string, string, string) bool { return f }, func(string) bool { return drained })
	}
	if _, err := commit(limits, plan, true, true); err == nil {
		t.Fatal("first policy accepted without protected operator selection")
	}
	if err := stageWindowsRelayCapacitySelectedPlan(lease, owner, journal, selected, relay, generation); err != nil {
		t.Fatal(err)
	}
	wrongLimits := make(map[string]any, len(limits))
	for key, value := range limits {
		wrongLimits[key] = value
	}
	wrongLimits["maxProfiles"] = "1"
	if _, err := commit(wrongLimits, plan, true, true); err == nil {
		t.Fatal("different limits accepted")
	}
	wrongPlan := make(map[string]any, len(plan))
	for key, value := range plan {
		wrongPlan[key] = value
	}
	wrongPlan["brokerBudgetDigest"] = h("f")
	if _, err := commit(limits, wrongPlan, true, true); err == nil {
		t.Fatal("different physical budget digest accepted")
	}
	if _, err := commit(limits, plan, false, true); err == nil {
		t.Fatal("unverified F accepted")
	}
	if _, err := commit(limits, plan, true, false); err == nil {
		t.Fatal("unverified drain accepted")
	}
	digest, err := commit(limits, plan, true, true)
	if err != nil || !windowsRelayCapacityRecordHex(digest, false) {
		t.Fatalf("selected first policy rejected: %v", err)
	}
	if repeated, err := commit(limits, plan, true, true); err != nil || repeated != digest {
		t.Fatalf("exact retry changed policy: %v", err)
	}
	if _, err := journal.commitSelectedFirstPolicyAfterDrainedLocked(lease, identity, schema,
		relay, h("c"), "1", h("7"), h("3"), h("6"), limits, plan,
		func(string, string, string) bool { return true }, func(string) bool { return true }); err == nil {
		t.Fatal("foreign generation accepted")
	}
}

func TestWindowsRelayCapacityFirstPolicyRejectsCorruptRetainedSelection(t *testing.T) {
	lease, identity, schema, journal, owner := testWindowsRelayCapacityCommittedSchema(t)
	root, ok := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacitySelectedPlanRoot)
	if !ok || windowsRelayCapacityCreateRoot(root, owner) != nil ||
		windowsRelayCapacityCreateProtected(filepath.Join(root, windowsRelayCapacitySelectedPlanFile), owner, []byte(`{}`)) != nil {
		t.Fatal("could not create damaged Host selection fixture")
	}
	base, _, _ := testWindowsRelayCapacityV2Records(t, journal.key, false)
	h := func(digit string) string { return strings.Repeat(digit, 64) }
	if _, err := journal.commitSelectedFirstPolicyAfterDrainedLocked(lease, identity, schema,
		h("a"), h("b"), "1", h("7"), h("3"), h("6"),
		base["limits"].(map[string]any), base["operatorPlan"].(map[string]any),
		func(string, string, string) bool { return true }, func(string) bool { return true }); err == nil {
		t.Fatal("damaged protected selection was accepted")
	}
	if state, _, err := journal.storageState(); err != nil || state != "EMPTY" {
		t.Fatalf("damaged selection changed policy journal: %s %v", state, err)
	}
}
