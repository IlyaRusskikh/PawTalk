//go:build linux

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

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
	cap := relayCapacityOperatorCapabilities{checkpointBinding: strings.Repeat("c", 64),
		requirePaused: func(relayHostBinding) error { return nil }}
	starter, err := installedRelayCapacityPlanStarter(launch, cap.checkpointBinding)
	if err != nil || starter == nil {
		t.Fatalf("exact installed plan did not construct a managed starter: %v", err)
	}
	policy, err := relayCapacityOperatorPolicy(scope, launch, cap)
	if err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	if policy.directConsent.filePreviewCapability {
		t.Fatal("existing signed gallery plan silently enabled preview")
	}
	_, previewLaunch := testLinuxCapacityOperatorLaunch(t)
	previewLaunch.plan["directConsent"].(map[string]any)["filePreviewCapability"] = "0"
	disabled, err := relayCapacityOperatorPolicy(scope, previewLaunch, cap)
	if err != nil || disabled.directConsent.filePreviewCapability {
		t.Fatalf("explicit preview opt-out changed owner: %v", err)
	}
	previewLaunch.plan["directConsent"].(map[string]any)["filePreviewCapability"] = "1"
	preview, err := relayCapacityOperatorPolicy(scope, previewLaunch, cap)
	if err != nil || !preview.directConsent.filePreviewCapability {
		t.Fatalf("explicit signed preview plan failed: %v", err)
	}
	if policy.queue.MaxReservedBytes != 10000-2048 || policy.queue.MaxReservations != 10 ||
		policy.operatorAccess.Capacity.TotalProfiles != 50 || policy.checkpoint.maxBrokerBytes != 2000000 ||
		policy.invitePolicy == nil || !policy.invitePolicy.valid(relayStartupMaxAuthorityRows) ||
		policy.invitePolicy.maxStored != 20 || policy.invitePolicy.maxOutstandingPerIssuer != 1 ||
		policy.invitePolicy.rates.authTotal != 50 || policy.invitePolicy.rates.contactTotal != 1 ||
		policy.invitePolicy.rates.contactIP != 1 ||
		policy.attachments.limits.MaxAttachmentBytes != 1 ||
		policy.attachments.limits.MaxSenderReservedBytes != 10000 || policy.resourcePressure.cpuHigh != 80 ||
		policy.resourcePressure.sample != nil || policy.attachments.openFiles != nil {
		t.Fatal("operator plan was replaced by static candidate values")
	}
	launch.plan["admission"].(map[string]any)["storedRecords"] = "100"
	if policy.operatorAccess.Grants.StoredRecords != 20 {
		t.Fatal("source mutation changed copied owner")
	}
	if policy.invitePolicy.maxStored != 20 {
		t.Fatal("source mutation changed retained invitation capacity")
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.gate.invitePolicy = policy.invitePolicy
	fixture.gate.operatorAccess = policy.operatorAccess
	if newRelayInvitationRedeemer(fixture.gate) == nil {
		t.Fatal("managed owner did not enable invitation redemption")
	}
	rate := newRelayRequestRate(policy.invitePolicy.rates, time.Now)
	if _, err := rate.admitIngress(context.Background(), "submitFriend", "127.0.0.1:1234"); err != nil {
		t.Fatalf("first signed-budget contact denied: %v", err)
	}
	if _, err := rate.admitIngress(context.Background(), "submitFriend", "127.0.0.1:1234"); err != errRelayRequestRate {
		t.Fatalf("second contact bypassed signed one-reservation rate: %v", err)
	}
	launch.plan["friendRequest"].(map[string]any)["maxReservedBytes"] = "10000"
	if _, err := relayCapacityOperatorPolicy(scope, launch, cap); err == nil {
		t.Fatal("aggregate queue overcommit accepted")
	}
	if starter, err := installedRelayCapacityPlanStarter(launch, cap.checkpointBinding); err == nil || starter != nil {
		t.Fatal("invalid plan constructed a managed starter")
	}
}

func TestLinuxCapacityTypingRequiresExactHostOperatorPlan(t *testing.T) {
	_, launch := testLinuxCapacityOperatorLaunch(t)
	launch.plan["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "3"}
	proof := &relayCapacityProofContent{record: map[string]any{"minimumRelayCapacityProtocol": "2"}, limits: launch.limits}
	if !launch.matchesHost(proof, launch.plan) {
		t.Fatal("exact Host typing plan rejected")
	}
	budget, err := relayCapacityTypingBudgetFromPlan(launch.plan, proof.limits)
	if err != nil || !budget.enabled || budget.waiters != 2 || budget.connections != 3 {
		t.Fatalf("exact Host budget rejected: %+v %v", budget, err)
	}
	foreign := make(map[string]any, len(launch.plan))
	for name, value := range launch.plan {
		foreign[name] = value
	}
	foreign["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "4"}
	if launch.matchesHost(proof, foreign) {
		t.Fatal("different Host typing budget accepted")
	}
}

func TestLinuxCapacityPreacceptSelectionStaysClosedInStockMailbox(t *testing.T) {
	scope, launch := testLinuxCapacityOperatorLaunch(t)
	cap := relayCapacityOperatorCapabilities{checkpointBinding: strings.Repeat("c", 64),
		requirePaused: func(relayHostBinding) error { return nil }}
	legacy, err := relayCapacityOperatorPolicy(scope, launch, cap)
	if err != nil || legacy.preaccept != nil {
		t.Fatalf("legacy plan acquired preaccept: %+v %v", legacy.preaccept, err)
	}
	launch.plan["preaccept"] = map[string]any{"maxCapabilities": "2", "maxRetainedEvents": "4",
		"maxEventsPerCapability": "2", "maxEnvelopeBytes": "1024",
		"maxReservedBytes": "2048", "maxTTLms": "60000"}
	proof := &relayCapacityProofContent{record: map[string]any{"minimumRelayCapacityProtocol": "2"}, limits: launch.limits}
	if !launch.matchesHost(proof, launch.plan) {
		t.Fatal("exact Host preaccept plan rejected")
	}
	policy, err := relayCapacityOperatorPolicy(scope, launch, cap)
	if err != nil || policy.preaccept == nil || policy.preaccept.MaxCapabilities != 2 ||
		policy.preaccept.MaxLifetime != time.Minute {
		t.Fatalf("signed preaccept limits not selected: %+v %v", policy.preaccept, err)
	}
	// This choice alone cannot open the endpoint before v4 payload recovery,
	// all-device evidence and the full privacy transcript qualify.
	if (relayDeviceMailbox{}).qualifiedOpaqueFriendCapacity() {
		t.Fatal("Host plan alone opened the stock preaccept mailbox")
	}
	foreign := make(map[string]any, len(launch.plan))
	for key, value := range launch.plan {
		foreign[key] = value
	}
	foreign["preaccept"] = map[string]any{"maxCapabilities": "3", "maxRetainedEvents": "4",
		"maxEventsPerCapability": "2", "maxEnvelopeBytes": "1024",
		"maxReservedBytes": "2048", "maxTTLms": "60000"}
	if launch.matchesHost(proof, foreign) {
		t.Fatal("different Host preaccept budget accepted")
	}
}

func TestLinuxCapacityInvitationHonorsTightSignedBounds(t *testing.T) {
	scope, launch := testLinuxCapacityOperatorLaunch(t)
	plan := launch.plan
	plan["admission"].(map[string]any)["storedRecords"] = "2"
	plan["friendRequest"].(map[string]any)["codeMaxLifetimeMs"] = "1"
	plan["rosterPublication"].(map[string]any)["maxWindowMs"] = "1"
	cap := relayCapacityOperatorCapabilities{checkpointBinding: strings.Repeat("c", 64),
		requirePaused: func(relayHostBinding) error { return nil }}
	policy, err := relayCapacityOperatorPolicy(scope, launch, cap)
	if err != nil || policy.invitePolicy == nil || policy.invitePolicy.maxStored != 2 ||
		policy.invitePolicy.maxOutstandingPerIssuer != 1 || policy.invitePolicy.maxLifetime != 1*time.Millisecond ||
		policy.invitePolicy.maxRosterWindow != 1*time.Millisecond ||
		policy.invitePolicy.rates.contactTotal != 1 || policy.invitePolicy.rates.contactIP != 1 ||
		policy.invitePolicy.rates.newProfile != 1 || policy.invitePolicy.rates.newDevice != 1 {
		t.Fatalf("tight signed invitation bounds were widened: %v", err)
	}
	plan["admission"].(map[string]any)["activePerIssuer"] = "3"
	if later, err := relayCapacityOperatorPolicy(scope, launch, cap); err != nil ||
		later.invitePolicy.maxOutstandingPerIssuer != 2 {
		t.Fatalf("issuer invitation bound exceeded retained signed capacity: %v", err)
	}
}
