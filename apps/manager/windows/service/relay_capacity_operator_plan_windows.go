//go:build windows

package main

import (
	"encoding/json"
	"strings"
)

// Exact EAR-23 v2 plan fields. No preset, omitted limit or default grants
// authority. These checks mirror the cross-component wire contract.
var windowsRelayCapacityPlanSections = map[string][]string{
	"admission":         {"reservedMembers", "activePerProfile", "activePerIssuer", "storedRecords", "grantMaxLifetimeMs"},
	"sessions":          {"maxPending", "maxInFlight"},
	"attachments":       {"maxFileBytes", "maxSenderReservedBytes", "maxReservations", "maxRetainedReservations", "maxSenderReservations", "maxSenderRetained"},
	"friendRequest":     {"maxEnvelopeBytes", "maxReservedBytes", "maxReservations", "maxRetainedReservations", "maxTTLms", "resolutions", "maxStoredCodes", "maxUsesPerCode", "codeMaxLifetimeMs"},
	"signalPreKeys":     {"maxTotal", "maxPerDevice"},
	"directConsent":     {"maxOffers", "maxPairs", "challengeTTLms", "maxLeaseMs", "policyDigest", "siblingMaxCollections", "siblingCollectionTTLms", "readReceiptCapability", "standbyCapability", "fileGalleryCapability"},
	"rosterPublication": {"maxWindowMs", "maxStoredProfiles"},
	"enrollment":        {"intentTTLms", "grantTTLms", "maxPending", "maxPerSession"},
	"checkpoint":        {"maxAttachments", "maxBrokerBytes", "retainUntilRelease"},
	"pressure":          {"cpuHigh", "cpuLow", "memoryHigh", "memoryLow", "diskLowBytes", "diskHighBytes", "intervalMs"},
	"intakeControl":     {"maxResponseBytes"},
	"grantInactivity":   {"idleMs", "drainMs", "trackGrantActivity"},
}

func windowsRelayCapacityOperatorPlanDomain(plan map[string]any) string {
	if _, present := plan["preaccept"]; present {
		return "pawtalk/relay-capacity/operator-plan/v4"
	}
	if _, present := plan["typing"]; present {
		return "pawtalk/relay-capacity/operator-plan/v3"
	}
	consent, _ := plan["directConsent"].(map[string]any)
	if _, present := consent["filePreviewCapability"]; present {
		return "pawtalk/relay-capacity/operator-plan/v2"
	}
	return "pawtalk/relay-capacity/operator-plan/v1"
}

func windowsRelayCapacityValidateOperatorPlan(plan map[string]any, limits map[string]uint64) error {
	typing, hasTyping := plan["typing"]
	preaccept, hasPreaccept := plan["preaccept"]
	fields := len(windowsRelayCapacityPlanSections) + 1
	if hasTyping {
		fields++
	}
	if hasPreaccept {
		fields++
	}
	if len(plan) != fields ||
		!windowsRelayCapacityRecordHex(windowsRelayCapacityRecordString(plan, "brokerBudgetDigest"), false) {
		return errWindowsRelayCapacityPolicyRecord
	}
	if hasTyping {
		budget, ok := typing.(map[string]any)
		if !ok || !windowsRelayCapacityExactFields(budget, []string{"typingEnabled", "maxWaiters", "maxConnections"}) {
			return errWindowsRelayCapacityPolicyRecord
		}
		enabled := windowsRelayCapacityRecordString(budget, "typingEnabled")
		waiters, waitersOK := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(budget, "maxWaiters"), false)
		connections, connectionsOK := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(budget, "maxConnections"), false)
		if !waitersOK || !connectionsOK ||
			!(enabled == "0" && waiters == 0 && connections == 0 ||
				enabled == "1" && waiters >= 1 && waiters <= 1024 &&
					connections > waiters && connections <= 1025 && connections <= limits["maxConnections"]) {
			return errWindowsRelayCapacityPolicyRecord
		}
	}
	if hasPreaccept {
		budget, ok := preaccept.(map[string]any)
		fields := []string{"maxCapabilities", "maxRetainedEvents", "maxEventsPerCapability", "maxEnvelopeBytes", "maxReservedBytes", "maxTTLms"}
		if !ok || !windowsRelayCapacityExactFields(budget, fields) {
			return errWindowsRelayCapacityPolicyRecord
		}
		values := make(map[string]uint64, len(fields))
		for _, field := range fields {
			value, ok := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(budget, field), true)
			if !ok {
				return errWindowsRelayCapacityPolicyRecord
			}
			values[field] = value
		}
		if values["maxCapabilities"] > 100000 || values["maxRetainedEvents"] > 100000 ||
			values["maxEventsPerCapability"] > values["maxRetainedEvents"] ||
			values["maxEnvelopeBytes"] > 256*1024 || values["maxReservedBytes"] < values["maxEnvelopeBytes"] ||
			values["maxReservedBytes"] > limits["maxQueuedBytes"] ||
			values["maxTTLms"] > limits["messageTTLMs"] || values["maxTTLms"] > 30*24*60*60*1000 {
			return errWindowsRelayCapacityPolicyRecord
		}
	}
	numbers := make(map[string]map[string]uint64, len(windowsRelayCapacityPlanSections))
	for section, fields := range windowsRelayCapacityPlanSections {
		values, ok := plan[section].(map[string]any)
		if section == "directConsent" {
			if _, present := values["filePreviewCapability"]; present {
				fields = append(append([]string{}, fields...), "filePreviewCapability")
			}
		}
		if !ok || !windowsRelayCapacityExactFields(values, fields) {
			return errWindowsRelayCapacityPolicyRecord
		}
		numbers[section] = make(map[string]uint64, len(fields))
		for _, name := range fields {
			value := windowsRelayCapacityRecordString(values, name)
			if section == "directConsent" && name == "policyDigest" {
				if !windowsRelayCapacityRecordHex(value, false) {
					return errWindowsRelayCapacityPolicyRecord
				}
				continue
			}
			flag := section == "friendRequest" && name == "resolutions" ||
				section == "checkpoint" && name == "retainUntilRelease" ||
				section == "grantInactivity" && name == "trackGrantActivity" ||
				section == "directConsent" && (name == "readReceiptCapability" || name == "standbyCapability" || name == "fileGalleryCapability" || name == "filePreviewCapability")
			if flag && value != "0" && value != "1" {
				return errWindowsRelayCapacityPolicyRecord
			}
			zeroOK := section == "attachments" && (name == "maxRetainedReservations" || name == "maxSenderRetained") ||
				section == "friendRequest" && name == "maxRetainedReservations" ||
				section == "pressure" && (name == "cpuLow" || name == "memoryLow")
			n, ok := windowsRelayCapacityRecordDecimal(value, !zeroOK && !flag)
			if !ok || strings.HasSuffix(strings.ToLower(name), "ms") && n > 9223372036854 {
				return errWindowsRelayCapacityPolicyRecord
			}
			numbers[section][name] = n
		}
	}
	get := func(section, field string) uint64 { return numbers[section][field] }
	if get("admission", "reservedMembers") > limits["maxProfiles"] ||
		get("directConsent", "filePreviewCapability") > get("directConsent", "fileGalleryCapability") ||
		get("admission", "activePerProfile") > get("admission", "reservedMembers") ||
		get("admission", "activePerIssuer") > get("admission", "reservedMembers") ||
		get("admission", "storedRecords") < get("admission", "reservedMembers") ||
		get("sessions", "maxPending") > limits["maxConnections"] ||
		get("sessions", "maxInFlight") > limits["maxConnections"] ||
		get("attachments", "maxFileBytes") > limits["maxAttachmentBytes"] ||
		get("attachments", "maxSenderReservedBytes") > limits["maxAttachmentBytes"] ||
		get("attachments", "maxRetainedReservations") > get("checkpoint", "maxAttachments") ||
		get("attachments", "maxReservations") > get("checkpoint", "maxAttachments") ||
		get("attachments", "maxSenderReservations") > get("attachments", "maxReservations") ||
		get("attachments", "maxSenderRetained") > get("attachments", "maxRetainedReservations") ||
		get("friendRequest", "maxEnvelopeBytes") > 256*1024 ||
		get("friendRequest", "maxReservedBytes") < get("friendRequest", "maxEnvelopeBytes") ||
		get("friendRequest", "maxReservedBytes") >= limits["maxQueuedBytes"] ||
		get("friendRequest", "maxRetainedReservations") > get("friendRequest", "maxReservations") ||
		get("friendRequest", "maxReservations") > 100000 ||
		get("friendRequest", "maxRetainedReservations") > 100000 ||
		get("directConsent", "challengeTTLms") >= get("directConsent", "maxLeaseMs") ||
		get("directConsent", "maxLeaseMs") >= get("friendRequest", "maxTTLms") ||
		get("enrollment", "intentTTLms") >= get("enrollment", "grantTTLms") ||
		get("enrollment", "grantTTLms") > get("admission", "grantMaxLifetimeMs") ||
		get("rosterPublication", "maxStoredProfiles") < limits["maxProfiles"] ||
		get("signalPreKeys", "maxPerDevice") > get("signalPreKeys", "maxTotal") ||
		get("checkpoint", "maxBrokerBytes") > limits["maxQueuedBytes"] ||
		get("checkpoint", "maxAttachments") < get("attachments", "maxReservations") ||
		get("pressure", "cpuLow") >= get("pressure", "cpuHigh") || get("pressure", "cpuHigh") > 100 ||
		get("pressure", "memoryLow") >= get("pressure", "memoryHigh") || get("pressure", "memoryHigh") > 100 ||
		get("pressure", "diskLowBytes") >= get("pressure", "diskHighBytes") ||
		get("pressure", "intervalMs") < 1000 || get("pressure", "intervalMs") > 30000 ||
		get("checkpoint", "retainUntilRelease") != 1 ||
		get("grantInactivity", "trackGrantActivity") != 1 ||
		get("intakeControl", "maxResponseBytes") > min(get("friendRequest", "maxEnvelopeBytes"), limits["maxQueuedBytes"]) ||
		get("grantInactivity", "drainMs") > limits["messageTTLMs"] ||
		get("admission", "grantMaxLifetimeMs") > 30*24*60*60*1000 ||
		get("friendRequest", "maxTTLms") > 30*24*60*60*1000 ||
		get("friendRequest", "codeMaxLifetimeMs") > 30*24*60*60*1000 ||
		get("enrollment", "grantTTLms") > 30*24*60*60*1000 {
		return errWindowsRelayCapacityPolicyRecord
	}
	canonical, err := json.Marshal(plan)
	if err != nil || len(canonical) > 1900 {
		return errWindowsRelayCapacityPolicyRecord
	}
	return nil
}
