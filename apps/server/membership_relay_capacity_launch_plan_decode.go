package main

import (
	"encoding/json"
	"strings"

	"pawtalk/server/internal/relaypolicy"
)

// decodeRelayCapacityLaunchPlan checks the exact operator choice independently
// of the platform-specific trusted source. It grants no Relay authority.
func decodeRelayCapacityLaunchPlan(raw []byte, relayID, generation, runtime, session string) (*relayCapacityLaunchPlan, error) {
	if !relayCapacityHex(relayID, false) || !relayCapacityHex(generation, false) ||
		!relayCapacityHex(runtime, false) || !relayCapacityHex(session, false) {
		return nil, errRelayCapacityRecord
	}
	record, err := decodeRelayCapacityRecord(raw)
	if err != nil || !relayCapacityFields(record, []string{"schemaVersion", "binding", "limits", "operatorPlan", "brokerBudgets"}) ||
		relayCapacityString(record, "schemaVersion") != "2" {
		return nil, errRelayCapacityRecord
	}
	binding, ok := record["binding"].(map[string]any)
	if !ok || !relayCapacityFields(binding, []string{"relayID", "relayGeneration", "runtimeInstanceID", "sessionNonce"}) ||
		relayCapacityString(binding, "relayID") != relayID ||
		relayCapacityString(binding, "relayGeneration") != generation ||
		relayCapacityString(binding, "runtimeInstanceID") != runtime ||
		relayCapacityString(binding, "sessionNonce") != session {
		return nil, errRelayCapacityRecord
	}
	limits, ok := record["limits"].(map[string]any)
	if !ok {
		return nil, errRelayCapacityRecord
	}
	plan, ok := record["operatorPlan"].(map[string]any)
	if !ok || validateRelayCapacityOperatorPlan(plan, limits) != nil {
		return nil, errRelayCapacityRecord
	}
	budgets, ok := record["brokerBudgets"].(map[string]any)
	if !ok || !relayCapacityFields(budgets, []string{"state", "device", "firstContact"}) ||
		relayCapacityString(budgets, "state") != "PINNED" {
		return nil, errRelayCapacityRecord
	}
	budgetRaw, err := json.Marshal(budgets)
	if err != nil || relayCapacityString(plan, "brokerBudgetDigest") !=
		relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", budgetRaw) {
		return nil, errRelayCapacityRecord
	}
	device, ok := budgets["device"].(map[string]any)
	if !ok || !relayCapacityFields(device, []string{"streamID", "maxRecords", "maxBytes", "payloadOverheadBytes", "markerBytes"}) ||
		!strings.HasPrefix(relayCapacityString(device, "streamID"), "PAWTALK_MAILBOX_") ||
		!relayCapacityHex(strings.TrimPrefix(relayCapacityString(device, "streamID"), "PAWTALK_MAILBOX_"), false) {
		return nil, errRelayCapacityRecord
	}
	scope := relaypolicy.FriendCodeScope{RelayID: relayID, GenerationID: generation}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil || relayCapacityString(device, "streamID") != stream {
		return nil, errRelayCapacityRecord
	}
	for _, field := range []string{"maxRecords", "maxBytes", "payloadOverheadBytes", "markerBytes"} {
		if !relayCapacityDecimal(relayCapacityString(device, field), true) {
			return nil, errRelayCapacityRecord
		}
	}
	first, ok := budgets["firstContact"].(map[string]any)
	if !ok || !relayCapacityFields(first, []string{"maxEnvelopeBytes", "maxReservedBytes", "maxReservations", "maxRetainedReservations", "resolutions"}) {
		return nil, errRelayCapacityRecord
	}
	friend := plan["friendRequest"].(map[string]any)
	for _, field := range []string{"maxEnvelopeBytes", "maxReservedBytes", "maxReservations", "maxRetainedReservations", "resolutions"} {
		if relayCapacityString(first, field) != relayCapacityString(friend, field) {
			return nil, errRelayCapacityRecord
		}
	}
	return &relayCapacityLaunchPlan{limits: limits, plan: plan, brokerBudgets: budgets, runtime: runtime, session: session}, nil
}
