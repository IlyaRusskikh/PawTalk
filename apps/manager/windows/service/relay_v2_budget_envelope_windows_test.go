//go:build windows

package main

import "testing"

func TestWindowsRelayV2RetainedEnvelopeBindsF6Selection(t *testing.T) {
	split := testWindowsRelayV2BudgetPolicy()
	device := split["previousV1"].(map[string]any)
	limits := map[string]any{"maxQueuedBytes": "3000"}
	operator := map[string]any{"friendRequest": map[string]any{"maxReservedBytes": "200"}}
	active := map[string]any{"limits": limits, "operatorPlan": operator}
	selected := map[string]any{"limits": limits, "operatorPlan": operator,
		"brokerBudgets": map[string]any{"device": device}}
	if got, err := windowsRelayV2RetainedEnvelope(active, selected, split); err != nil || got != "1190" {
		t.Fatalf("F6 device envelope = %q, %v", got, err)
	}
	changed := map[string]any{"limits": limits, "operatorPlan": operator,
		"brokerBudgets": map[string]any{"device": map[string]any{
			"streamID": device["streamID"], "maxRecords": "12", "maxBytes": "1201",
			"payloadOverheadBytes": "10", "markerBytes": "8"}}}
	if _, err := windowsRelayV2RetainedEnvelope(active, changed, split); err == nil {
		t.Fatal("accepted physical v1 budget different from signed F6 selection")
	}
	selected["limits"] = map[string]any{"maxQueuedBytes": "3001"}
	if _, err := windowsRelayV2RetainedEnvelope(active, selected, split); err == nil {
		t.Fatal("accepted changed retained F6 policy")
	}
}
