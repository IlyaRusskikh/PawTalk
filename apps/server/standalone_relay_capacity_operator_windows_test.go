//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestWindowsCapacityOperatorPolicyUsesExactHostPlan(t *testing.T) {
	plan, limits := testRelayCapacityOperatorPlan()
	plan["admission"].(map[string]any)["storedRecords"] = "20"
	plan["checkpoint"].(map[string]any)["maxBrokerBytes"] = "2000000"
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{"streamID": stream,
		"maxRecords": "10", "maxBytes": "1000000", "payloadOverheadBytes": "1024", "markerBytes": "1024"},
		"firstContact": map[string]any{"maxEnvelopeBytes": "1024", "maxReservedBytes": "2048",
			"maxReservations": "1", "maxRetainedReservations": "1", "resolutions": "1"}}
	raw, err := json.Marshal(budgets)
	if err != nil {
		t.Fatal(err)
	}
	plan["brokerBudgetDigest"] = relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", raw)
	launch := &relayCapacityLaunchPlan{limits: limits, plan: plan, brokerBudgets: budgets}
	cap := relayCapacityOperatorCapabilities{checkpointBinding: strings.Repeat("c", 64),
		requirePaused: func(relayHostBinding) error { return nil }}
	policy, err := relayCapacityOperatorPolicy(scope, launch, cap)
	if err != nil || policy.queue.MaxReservedBytes != 10000-2048 ||
		policy.operatorAccess.Capacity.TotalProfiles != 50 || policy.checkpoint.maxBrokerBytes != 2000000 ||
		policy.attachments.limits.MaxSenderReservedBytes != 10000 {
		t.Fatalf("Windows exact Host plan did not produce the qualified policy: %v", err)
	}
	plan["friendRequest"].(map[string]any)["maxReservedBytes"] = "10000"
	if _, err := relayCapacityOperatorPolicy(scope, launch, cap); err == nil {
		t.Fatal("aggregate budget overcommit was accepted")
	}
}
