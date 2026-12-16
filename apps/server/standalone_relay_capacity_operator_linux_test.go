//go:build linux

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func testLinuxCapacityOperatorLaunch(t *testing.T) (relaypolicy.FriendCodeScope, *relayCapacityLaunchPlan) {
	t.Helper()
	plan, limits := testRelayCapacityOperatorPlan()
	plan["admission"].(map[string]any)["storedRecords"] = "20"
	plan["checkpoint"].(map[string]any)["maxBrokerBytes"] = "2000000"
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	budgets := map[string]any{"state": "PINNED", "device": map[string]any{"streamID": stream, "maxRecords": "10", "maxBytes": "1000000",
		"payloadOverheadBytes": "1024", "markerBytes": "1024"}, "firstContact": map[string]any{"maxEnvelopeBytes": "1024", "maxReservedBytes": "2048", "maxReservations": "1", "maxRetainedReservations": "1", "resolutions": "1"}}
	raw, _ := json.Marshal(budgets)
	plan["brokerBudgetDigest"] = relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", raw)
	return scope, &relayCapacityLaunchPlan{limits: limits, plan: plan, brokerBudgets: budgets}
}

func TestLinuxCapacityOperatorPolicyUsesExactPlan(t *testing.T) {
	scope, launch := testLinuxCapacityOperatorLaunch(t)
	proof := &relayCapacityProofContent{record: map[string]any{"minimumRelayCapacityProtocol": "2"}, limits: launch.limits}
	if !launch.matchesHost(proof, launch.plan) {
		t.Fatal("matching Host choice rejected")
	}
	foreign := map[string]any{}
	for key, value := range launch.plan {
		foreign[key] = value
	}
	foreign["brokerBudgetDigest"] = strings.Repeat("d", 64)
	if launch.matchesHost(proof, foreign) {
		t.Fatal("different Host choice accepted")
	}
	cap := linuxCapacityOperatorCapabilities{checkpointBinding: strings.Repeat("c", 64),
		requirePaused: func(relayHostBinding) error { return nil }}
	starter, err := installedRelayCapacityPlanStarter(launch, cap.checkpointBinding)
	if err != nil || starter == nil {
		t.Fatalf("exact installed plan did not construct a managed starter: %v", err)
	}
	policy, err := linuxCapacityOperatorPolicy(scope, launch, cap)
	if err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	if policy.queue.MaxReservedBytes != 10000-2048 || policy.queue.MaxReservations != 10 ||
		policy.operatorAccess.Capacity.TotalProfiles != 50 || policy.checkpoint.maxBrokerBytes != 2000000 ||
		policy.attachments.limits.MaxAttachmentBytes != 1 ||
		policy.attachments.limits.MaxSenderReservedBytes != 10000 || policy.resourcePressure.cpuHigh != 80 ||
		policy.resourcePressure.sample != nil || policy.attachments.openFiles != nil {
		t.Fatal("operator plan was replaced by static candidate values")
	}
	launch.plan["admission"].(map[string]any)["storedRecords"] = "100"
	if policy.operatorAccess.Grants.StoredRecords != 20 {
		t.Fatal("source mutation changed copied owner")
	}
	launch.plan["friendRequest"].(map[string]any)["maxReservedBytes"] = "10000"
	if _, err := linuxCapacityOperatorPolicy(scope, launch, cap); err == nil {
		t.Fatal("aggregate queue overcommit accepted")
	}
	if starter, err := installedRelayCapacityPlanStarter(launch, cap.checkpointBinding); err == nil || starter != nil {
		t.Fatal("invalid plan constructed a managed starter")
	}
}
