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
		policy.invitePolicy == nil || !policy.invitePolicy.valid(relayStartupMaxAuthorityRows) ||
		policy.invitePolicy.maxStored != 20 || policy.invitePolicy.maxOutstandingPerIssuer != 1 ||
		policy.invitePolicy.rates.authTotal != 50 || policy.invitePolicy.rates.contactTotal != 1 ||
		policy.attachments.limits.MaxSenderReservedBytes != 10000 {
		t.Fatalf("Windows exact Host plan did not produce the qualified policy: %v", err)
	}
	if policy.directConsent.filePreviewCapability {
		t.Fatal("existing signed gallery plan silently enabled preview")
	}
	plan["directConsent"].(map[string]any)["filePreviewCapability"] = "0"
	disabled, err := relayCapacityOperatorPolicy(scope, launch, cap)
	if err != nil || disabled.directConsent.filePreviewCapability {
		t.Fatalf("explicit preview opt-out changed owner: %v", err)
	}
	plan["directConsent"].(map[string]any)["filePreviewCapability"] = "1"
	preview, err := relayCapacityOperatorPolicy(scope, launch, cap)
	if err != nil || !preview.directConsent.filePreviewCapability {
		t.Fatalf("explicit signed preview plan failed: %v", err)
	}
	delete(plan["directConsent"].(map[string]any), "filePreviewCapability")
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.gate.invitePolicy = policy.invitePolicy
	fixture.gate.operatorAccess = policy.operatorAccess
	if newRelayInvitationRedeemer(fixture.gate) == nil {
		t.Fatal("managed owner did not enable invitation redemption")
	}
	plan["friendRequest"].(map[string]any)["maxReservedBytes"] = "10000"
	if _, err := relayCapacityOperatorPolicy(scope, launch, cap); err == nil {
		t.Fatal("aggregate budget overcommit was accepted")
	}
}
