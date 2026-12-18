//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayCapacitySelectedPlanRequiresExactPhysicalBudget(t *testing.T) {
	h := func(digit string) string { return strings.Repeat(digit, 64) }
	var key [32]byte
	key[0] = 1
	base, _, _ := testWindowsRelayCapacityV2Records(t, key, false)
	relay, generation := h("a"), h("b")
	streamHash := sha256.Sum256([]byte("pawtalk-mailbox-stream\x00" + relay + "\x00" + generation))
	stream := "PAWTALK_MAILBOX_" + hex.EncodeToString(streamHash[:])
	limits := base["limits"].(map[string]any)
	plan := base["operatorPlan"].(map[string]any)
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{
		"streamID": stream, "maxRecords": "1000", "maxBytes": "123846400",
		"payloadOverheadBytes": "512", "markerBytes": "512"},
		"firstContact": map[string]any{"maxEnvelopeBytes": "4096", "maxReservedBytes": "4000000",
			"maxReservations": "100", "maxRetainedReservations": "100", "resolutions": "1"}}
	seal := func() {
		raw, _ := json.Marshal(budgets)
		plan["brokerBudgetDigest"] = windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", raw)
	}
	seal()
	record := map[string]any{"schemaVersion": "2", "relayID": relay, "relayGeneration": generation,
		"limits": limits, "operatorPlan": plan, "brokerBudgets": budgets}
	encode := func() []byte { raw, _ := json.Marshal(record); return raw }
	if got, err := decodeWindowsRelayCapacitySelectedPlan(encode(), relay, generation); err != nil || len(got) != 6 {
		t.Fatalf("valid operator selection rejected: %v", err)
	}
	budgets["device"].(map[string]any)["streamID"] = "PAWTALK_MAILBOX_" + h("f")
	seal()
	if _, err := decodeWindowsRelayCapacitySelectedPlan(encode(), relay, generation); err == nil {
		t.Fatal("foreign stream accepted with matching digest")
	}
	budgets["device"].(map[string]any)["streamID"] = stream
	budgets["device"].(map[string]any)["maxBytes"] = "123846399"
	seal()
	if _, err := decodeWindowsRelayCapacitySelectedPlan(encode(), relay, generation); err == nil {
		t.Fatal("physical budget below logical queue accepted")
	}
	budgets["device"].(map[string]any)["maxBytes"] = "123846400"
	seal()
	if _, err := decodeWindowsRelayCapacitySelectedPlan(encode(), relay, h("c")); err == nil {
		t.Fatal("foreign generation accepted")
	}
	budgets["firstContact"].(map[string]any)["maxRetainedReservations"] = "0"
	plan["friendRequest"].(map[string]any)["maxRetainedReservations"] = "0"
	seal()
	if _, err := decodeWindowsRelayCapacitySelectedPlan(encode(), relay, generation); err != nil {
		t.Fatalf("valid zero retained reservation budget rejected: %v", err)
	}
	lease, _, _, journal, owner := testWindowsRelayCapacityCommittedSchema(t)
	if state, _, err := journal.storageState(); err != nil || state != "EMPTY" {
		t.Fatalf("test Host policy is not empty: %s %v", state, err)
	}
	if err := stageWindowsRelayCapacitySelectedPlan(lease, owner, journal, encode(), relay, generation); err != nil {
		t.Fatalf("protected operator selection failed: %v", err)
	}
	if _, err := readWindowsRelayCapacitySelectedPlan(lease.control, owner, relay, generation); err != nil {
		t.Fatalf("protected operator selection could not reopen: %v", err)
	}
	if err := stageWindowsRelayCapacitySelectedPlan(lease, owner, journal, encode(), relay, generation); err != nil {
		t.Fatalf("exact lost-response retry failed: %v", err)
	}
	budgets["device"].(map[string]any)["maxRecords"] = "1001"
	seal()
	if err := stageWindowsRelayCapacitySelectedPlan(lease, owner, journal, encode(), relay, generation); err == nil {
		t.Fatal("different operator choice replaced protected selection")
	}
}
