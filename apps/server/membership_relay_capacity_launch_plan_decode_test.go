package main

import (
	"encoding/json"
	"pawtalk/server/internal/relaypolicy"
	"strings"
	"testing"
)

func TestRelayCapacityLaunchPlanDecodeBindsOperatorChoiceAndExactProcess(t *testing.T) {
	relay, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	runtime, session := strings.Repeat("c", 64), strings.Repeat("d", 64)
	plan, limits := testRelayCapacityOperatorPlan()
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(relaypolicy.FriendCodeScope{RelayID: relay, GenerationID: generation})
	if err != nil {
		t.Fatal(err)
	}
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{
		"streamID": stream, "maxRecords": "1", "maxBytes": "4096",
		"payloadOverheadBytes": "1", "markerBytes": "1"},
		"firstContact": map[string]any{"maxEnvelopeBytes": "1024", "maxReservedBytes": "2048",
			"maxReservations": "1", "maxRetainedReservations": "1", "resolutions": "1"}}
	budgetRaw, _ := json.Marshal(budgets)
	plan["brokerBudgetDigest"] = relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw)
	record := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": relay, "relayGeneration": generation, "runtimeInstanceID": runtime, "sessionNonce": session},
		"limits": limits, "operatorPlan": plan, "brokerBudgets": budgets}
	encode := func() []byte { raw, _ := json.Marshal(record); return raw }
	if got, err := decodeRelayCapacityLaunchPlan(encode(), relay, generation, runtime, session); err != nil ||
		got.runtime != runtime || got.session != session || got.plan["brokerBudgetDigest"] != plan["brokerBudgetDigest"] {
		t.Fatalf("exact launch plan rejected: %+v, %v", got, err)
	}
	if _, err := decodeRelayCapacityLaunchPlan(encode(), relay, generation, runtime, strings.Repeat("e", 64)); err == nil {
		t.Fatal("foreign process session accepted")
	}
	budgets["device"].(map[string]any)["streamID"] = "PAWTALK_MAILBOX_" + strings.Repeat("f", 64)
	budgetRaw, _ = json.Marshal(budgets)
	plan["brokerBudgetDigest"] = relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw)
	if _, err := decodeRelayCapacityLaunchPlan(encode(), relay, generation, runtime, session); err == nil {
		t.Fatal("foreign broker stream accepted with a matching digest")
	}
	budgets["device"].(map[string]any)["streamID"] = stream
	if _, err := decodeRelayCapacityLaunchPlan(encode(), relay, generation, runtime, session); err == nil {
		t.Fatal("uncommitted budget edit accepted")
	}
}
