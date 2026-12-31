//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// Compute the device mailbox envelope from the verified retained F6 policy.
// The selected v1 budget must still be the same signed operator choice; the
// proposed F7 split cannot change it. This value is passed to the broker
// worker under its one-shot MAC and checked again by the Server.
func windowsRelayV2RetainedEnvelope(active, selected, split map[string]any) (string, error) {
	if active == nil || selected == nil || split == nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	for _, field := range []string{"limits", "operatorPlan"} {
		a, errA := json.Marshal(active[field])
		b, errB := json.Marshal(selected[field])
		if errA != nil || errB != nil || !bytes.Equal(a, b) {
			return "", errWindowsRelayV2BudgetPolicy
		}
	}
	limits, ok := active["limits"].(map[string]any)
	if !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	operator, ok := active["operatorPlan"].(map[string]any)
	if !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	friend, ok := operator["friendRequest"].(map[string]any)
	if !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	budgets, ok := selected["brokerBudgets"].(map[string]any)
	if !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	device, ok := budgets["device"].(map[string]any)
	if !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	previous, ok := split["previousV1"].(map[string]any)
	if !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	for _, field := range windowsRelayV2BudgetFields {
		if device[field] != previous[field] {
			return "", errWindowsRelayV2BudgetPolicy
		}
	}
	queued, a := windowsRelayV2PositiveDecimal(limits["maxQueuedBytes"])
	reserved, b := windowsRelayV2PositiveDecimal(friend["maxReservedBytes"])
	deviceBytes, c := windowsRelayV2PositiveDecimal(device["maxBytes"])
	overhead, d := windowsRelayV2PositiveDecimal(device["payloadOverheadBytes"])
	if !a || !b || !c || !d || queued <= reserved || deviceBytes <= overhead {
		return "", errWindowsRelayV2BudgetPolicy
	}
	envelope := min(int64(256*1024), queued-reserved, deviceBytes-overhead)
	if envelope <= 0 {
		return "", errWindowsRelayV2BudgetPolicy
	}
	return strconv.FormatInt(envelope, 10), nil
}
