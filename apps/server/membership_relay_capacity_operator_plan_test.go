package main

import "testing"

func testRelayCapacityOperatorPlan() (map[string]any, map[string]any) {
	plan := map[string]any{"brokerBudgetDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	for section, fields := range relayCapacityOperatorSections {
		part := make(map[string]any, len(fields))
		for _, field := range fields {
			part[field] = "1"
		}
		plan[section] = part
	}
	set := func(s, f, v string) { plan[s].(map[string]any)[f] = v }
	set("directConsent", "policyDigest", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	set("admission", "grantMaxLifetimeMs", "3600000")
	set("friendRequest", "maxEnvelopeBytes", "1024")
	set("attachments", "maxSenderReservedBytes", "10000")
	set("friendRequest", "maxReservedBytes", "2048")
	set("friendRequest", "maxTTLms", "120000")
	set("directConsent", "challengeTTLms", "1000")
	set("directConsent", "maxLeaseMs", "60000")
	set("enrollment", "intentTTLms", "1000")
	set("enrollment", "grantTTLms", "60000")
	set("pressure", "cpuLow", "60")
	set("pressure", "cpuHigh", "80")
	set("pressure", "memoryLow", "60")
	set("pressure", "memoryHigh", "80")
	set("pressure", "diskLowBytes", "1000")
	set("pressure", "diskHighBytes", "2000")
	set("pressure", "intervalMs", "1000")
	set("rosterPublication", "maxStoredProfiles", "50")
	set("checkpoint", "maxAttachments", "10")
	set("intakeControl", "maxResponseBytes", "512")
	limits := map[string]any{"maxProfiles": "50", "maxConnections": "25", "maxAttachmentBytes": "100000", "maxQueuedBytes": "10000", "messageTTLMs": "120000"}
	return plan, limits
}

func TestRelayCapacityOperatorPlanRejectsIncompleteOrUnboundedChoices(t *testing.T) {
	plan, limits := testRelayCapacityOperatorPlan()
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	for _, change := range []struct{ section, field, value string }{
		{"friendRequest", "maxEnvelopeBytes", "999999"},
		{"attachments", "maxSenderReservedBytes", "100001"},
		{"directConsent", "policyDigest", "bad"},
		{"grantInactivity", "trackGrantActivity", "0"},
		{"pressure", "cpuLow", "80"},
		{"directConsent", "siblingCollectionTTLms", "9223372036855"},
		{"intakeControl", "maxResponseBytes", "2000"},
		{"grantInactivity", "idleMs", "10000000000000"},
	} {
		part := plan[change.section].(map[string]any)
		prior := part[change.field]
		part[change.field] = change.value
		if err := validateRelayCapacityOperatorPlan(plan, limits); err == nil {
			t.Fatalf("accepted %s.%s=%s", change.section, change.field, change.value)
		}
		part[change.field] = prior
	}
	delete(plan["sessions"].(map[string]any), "maxPending")
	if err := validateRelayCapacityOperatorPlan(plan, limits); err == nil {
		t.Fatal("accepted missing bound")
	}
}
