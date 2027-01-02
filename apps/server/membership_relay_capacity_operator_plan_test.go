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

func TestRelayCapacityOperatorPlanAcceptsStockRosterWindow(t *testing.T) {
	plan, limits := testRelayCapacityOperatorPlan()
	plan["rosterPublication"].(map[string]any)["maxWindowMs"] = "60000"
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		t.Fatalf("existing one-minute Host roster choice rejected: %v", err)
	}
	plan["rosterPublication"].(map[string]any)["maxWindowMs"] = "1800000"
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		t.Fatalf("stock 30-minute Host roster choice rejected: %v", err)
	}
}

func TestRelayCapacityTypingPlanRequiresSeparateDigestAndBudget(t *testing.T) {
	plan, limits := testRelayCapacityOperatorPlan()
	if relayCapacityOperatorPlanDomain(plan) != "pawtalk/relay-capacity/operator-plan/v1" {
		t.Fatal("legacy plan acquired typing domain")
	}
	plan["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "3"}
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil ||
		relayCapacityOperatorPlanDomain(plan) != "pawtalk/relay-capacity/operator-plan/v3" {
		t.Fatalf("valid typing plan rejected: %v", err)
	}
	for _, budget := range []map[string]any{
		{"typingEnabled": "0", "maxWaiters": "2", "maxConnections": "3"},
		{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "2"},
		{"typingEnabled": "1", "maxWaiters": "1025", "maxConnections": "1026"},
		{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "26"},
	} {
		plan["typing"] = budget
		if validateRelayCapacityOperatorPlan(plan, limits) == nil {
			t.Fatalf("accepted unbounded typing plan: %v", budget)
		}
	}
	plan["typing"] = map[string]any{"typingEnabled": "0", "maxWaiters": "0", "maxConnections": "0"}
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		t.Fatal(err)
	}
}

func TestRelayCapacityPreacceptPlanRequiresExplicitBoundedLeaf(t *testing.T) {
	plan, limits := testRelayCapacityOperatorPlan()
	if got := relayCapacityOperatorPlanDomain(plan); got != "pawtalk/relay-capacity/operator-plan/v1" {
		t.Fatalf("legacy domain changed: %s", got)
	}
	valid := map[string]any{"maxCapabilities": "2", "maxRetainedEvents": "4",
		"maxEventsPerCapability": "2", "maxEnvelopeBytes": "1024",
		"maxReservedBytes": "2048", "maxTTLms": "60000"}
	plan["preaccept"] = valid
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil ||
		relayCapacityOperatorPlanDomain(plan) != "pawtalk/relay-capacity/operator-plan/v4" {
		t.Fatalf("explicit preaccept plan rejected: %v", err)
	}
	plan["typing"] = map[string]any{"typingEnabled": "1", "maxWaiters": "2", "maxConnections": "3"}
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		t.Fatalf("combined typing/preaccept plan rejected: %v", err)
	}
	delete(plan, "typing")
	for field, bad := range map[string]string{
		"maxCapabilities": "0", "maxRetainedEvents": "100001",
		"maxEventsPerCapability": "5", "maxEnvelopeBytes": "262145",
		"maxReservedBytes": "10001", "maxTTLms": "120001",
	} {
		copy := make(map[string]any, len(valid))
		for key, value := range valid {
			copy[key] = value
		}
		copy[field] = bad
		plan["preaccept"] = copy
		if validateRelayCapacityOperatorPlan(plan, limits) == nil {
			t.Fatalf("unbounded preaccept %s=%s accepted", field, bad)
		}
	}
	plan["preaccept"] = map[string]any{"maxCapabilities": "2"}
	if validateRelayCapacityOperatorPlan(plan, limits) == nil {
		t.Fatal("partial preaccept leaf accepted")
	}
}

func TestRelayCapacityPreviewRequiresExplicitSignedPlanLeaf(t *testing.T) {
	plan, limits := testRelayCapacityOperatorPlan()
	if got := relayCapacityOperatorPlanDomain(plan); got != "pawtalk/relay-capacity/operator-plan/v1" {
		t.Fatalf("legacy plan domain changed: %s", got)
	}
	if relayCapacityPlanNumber(plan, "directConsent", "filePreviewCapability") != 0 {
		t.Fatal("legacy gallery plan unexpectedly enables preview")
	}
	consent := plan["directConsent"].(map[string]any)
	consent["filePreviewCapability"] = "0"
	if relayCapacityFields(consent, relayCapacityOperatorSections["directConsent"]) {
		t.Fatal("new preview plan fits the old exact Server field set")
	}
	if got := relayCapacityOperatorPlanDomain(plan); got != "pawtalk/relay-capacity/operator-plan/v2" {
		t.Fatalf("explicit preview plan domain not selected: %s", got)
	}
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		t.Fatalf("explicit preview plan rejected: %v", err)
	}
	if relayCapacityPlanNumber(plan, "directConsent", "filePreviewCapability") != 0 {
		t.Fatal("explicit preview opt-out enabled preview")
	}
	consent["filePreviewCapability"] = "1"
	if err := validateRelayCapacityOperatorPlan(plan, limits); err != nil {
		t.Fatalf("explicit preview opt-in rejected: %v", err)
	}
	for _, invalid := range []string{"2", "01", "false"} {
		consent["filePreviewCapability"] = invalid
		if err := validateRelayCapacityOperatorPlan(plan, limits); err == nil {
			t.Fatalf("accepted noncanonical preview flag %q", invalid)
		}
	}
	consent["filePreviewCapability"] = "1"
	consent["fileGalleryCapability"] = "0"
	if err := validateRelayCapacityOperatorPlan(plan, limits); err == nil {
		t.Fatal("accepted preview without gallery")
	}
	consent["fileGalleryCapability"] = "1"
	consent["unknownPreviewFlag"] = "1"
	if err := validateRelayCapacityOperatorPlan(plan, limits); err == nil {
		t.Fatal("accepted unknown preview plan leaf")
	}
}
