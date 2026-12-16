//go:build linux

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRestartFPermitPinsExactBrokerBudgets(t *testing.T) {
	budgets := map[string]any{
		"state": "PINNED",
		"device": map[string]any{
			"streamID":   "PAWTALK_MAILBOX_" + strings.Repeat("a", 64),
			"maxRecords": "100", "maxBytes": "4096", "payloadOverheadBytes": "512",
			"markerBytes": "512",
		},
		"firstContact": map[string]any{
			"maxEnvelopeBytes": "1024", "maxReservedBytes": "2048",
			"maxReservations": "1", "maxRetainedReservations": "1", "resolutions": "1",
		},
	}
	raw, err := json.Marshal(budgets)
	if err != nil {
		t.Fatal(err)
	}
	digest := relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", raw)
	if !relayCapacityRestartBudgetsMatch(budgets, digest) {
		t.Fatal("exact pinned budgets were rejected")
	}
	device := budgets["device"].(map[string]any)
	device["maxBytes"] = "4097"
	if relayCapacityRestartBudgetsMatch(budgets, digest) {
		t.Fatal("changed pinned budget was accepted for F renewal")
	}
	device["maxBytes"] = "4096"
	budgets["state"] = "ABSENT"
	if relayCapacityRestartBudgetsMatch(budgets, digest) {
		t.Fatal("absent pinned budget was accepted for F renewal")
	}
}
