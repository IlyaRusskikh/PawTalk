//go:build windows

package main

import (
	"encoding/json"
	"strings"
)

// V3 is restricted to the OPEN proof path. All physical budget fields must
// be present before Host compares their digest with its protected operator plan.
func validWindowsRelayCapacityBrokerBudgets(raw []byte) bool {
	fields, err := windowsRelayPlanJSONObject(raw)
	if err != nil || len(fields) != 3 || string(fields["state"]) != `"PINNED"` {
		return false
	}
	deviceFields, deviceErr := windowsRelayPlanJSONObject(fields["device"])
	firstFields, firstErr := windowsRelayPlanJSONObject(fields["firstContact"])
	if deviceErr != nil || firstErr != nil || len(deviceFields) != 5 || len(firstFields) != 5 {
		return false
	}
	var device, first map[string]string
	if json.Unmarshal(fields["device"], &device) != nil ||
		json.Unmarshal(fields["firstContact"], &first) != nil ||
		!strings.HasPrefix(device["streamID"], "PAWTALK_MAILBOX_") ||
		!windowsRelayCapacityRecordHex(strings.TrimPrefix(device["streamID"], "PAWTALK_MAILBOX_"), false) {
		return false
	}
	for _, key := range []string{"maxRecords", "maxBytes", "payloadOverheadBytes", "markerBytes"} {
		if !validWindowsRelayCapacityDecimal(device[key]) {
			return false
		}
	}
	for _, key := range []string{"maxEnvelopeBytes", "maxReservedBytes", "maxReservations"} {
		if !validWindowsRelayCapacityDecimal(first[key]) {
			return false
		}
	}
	if _, ok := windowsRelayCapacityRecordDecimal(first["maxRetainedReservations"], false); !ok {
		return false
	}
	return first["resolutions"] == "0" || first["resolutions"] == "1"
}
