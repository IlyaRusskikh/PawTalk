//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayWindowsCapacityLaunchPlanResponseBindsSessionAndChoice(t *testing.T) {
	h := func(digit string) string { return strings.Repeat(digit, 64) }
	relay, generation, runtime, nonce := h("a"), h("b"), h("c"), h("e")
	var secret [32]byte
	secret[0] = 7
	session := relayWindowsCapacityPlanSessionNonce(secret, runtime)
	if !relayCapacityHex(session, false) || session == relayWindowsCapacityPlanSessionNonce(secret, h("d")) {
		t.Fatal("plan session is not bound to the exact runtime")
	}
	plan, limits := testRelayCapacityOperatorPlan()
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(relaypolicy.FriendCodeScope{
		RelayID: relay, GenerationID: generation})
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
	launch := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": relay, "relayGeneration": generation, "runtimeInstanceID": runtime, "sessionNonce": session},
		"limits": limits, "operatorPlan": plan, "brokerBudgets": budgets}
	response := map[string]any{"operation": "capacity-launch-plan-result", "nonce": nonce,
		"runtimeInstanceID": runtime, "sessionNonce": session, "plan": launch}
	seal := func() []byte {
		delete(response, "mac")
		payload, _ := json.Marshal(response)
		response["mac"] = hex.EncodeToString(relayCapacityMAC(secret, relayWindowsCapacityPlanResponseDomain, payload))
		raw, _ := json.Marshal(response)
		return raw
	}
	raw := seal()
	if selected, err := decodeRelayWindowsCapacityLaunchPlanResponse(raw, nonce, runtime, session,
		relay, generation, secret); err != nil || selected == nil || selected.runtime != runtime {
		t.Fatalf("exact Host selection was rejected: %v", err)
	}
	for _, candidate := range []struct {
		name string
		raw  []byte
		n    string
		r    string
		s    string
	}{
		{"foreign nonce", raw, h("f"), runtime, session},
		{"foreign runtime", raw, nonce, h("f"), session},
		{"foreign session", raw, nonce, runtime, h("f")},
		{"duplicate field", append(raw[:len(raw)-1:len(raw)-1], []byte(`,"nonce":"`+nonce+`"}`)...), nonce, runtime, session},
	} {
		if _, err := decodeRelayWindowsCapacityLaunchPlanResponse(candidate.raw, candidate.n,
			candidate.r, candidate.s, relay, generation, secret); err == nil {
			t.Fatalf("%s accepted", candidate.name)
		}
	}
	launch["binding"].(map[string]any)["relayGeneration"] = h("f")
	if _, err := decodeRelayWindowsCapacityLaunchPlanResponse(seal(), nonce, runtime, session,
		relay, generation, secret); err == nil {
		t.Fatal("validly MACed foreign generation accepted")
	}
	launch["binding"].(map[string]any)["relayGeneration"] = generation
	budgets["device"].(map[string]any)["streamID"] = "PAWTALK_MAILBOX_" + h("f")
	budgetRaw, _ = json.Marshal(budgets)
	plan["brokerBudgetDigest"] = relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw)
	if _, err := decodeRelayWindowsCapacityLaunchPlanResponse(seal(), nonce, runtime, session,
		relay, generation, secret); err == nil {
		t.Fatal("validly MACed foreign stream accepted")
	}
}
