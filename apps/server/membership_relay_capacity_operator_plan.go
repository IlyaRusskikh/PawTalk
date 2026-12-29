package main

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// The Host policy carries exact operator choices. A transport-authenticated
// response is still rejected if any field is missing, extra or noncanonical.
var relayCapacityOperatorSections = map[string][]string{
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

var relayCapacityPreacceptFields = []string{"maxCapabilities", "maxRetainedEvents", "maxEventsPerCapability", "maxEnvelopeBytes", "maxReservedBytes", "maxTTLms"}

// An explicit preview leaf selects the next exact operator-plan shape inside
// the authenticated Host P v2 record. Existing plans retain their old meaning.
func relayCapacityOperatorPlanDomain(plan map[string]any) string {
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

func relayCapacityPlanNumber(plan map[string]any, section, field string) uint64 {
	node, _ := plan[section].(map[string]any)
	value, _ := strconv.ParseUint(relayCapacityString(node, field), 10, 64)
	return value
}

func validateRelayCapacityOperatorPlan(plan, limits map[string]any) error {
	raw, err := json.Marshal(plan)
	if err != nil || len(raw) > 1900 {
		return errRelayCapacityRecord
	}
	typing, hasTyping := plan["typing"]
	preaccept, hasPreaccept := plan["preaccept"]
	fields := len(relayCapacityOperatorSections) + 1
	if hasTyping {
		fields++
	}
	if hasPreaccept {
		fields++
	}
	if len(plan) != fields ||
		!relayCapacityHex(relayCapacityString(plan, "brokerBudgetDigest"), false) ||
		!relayCapacityFields(limits, relayCapacityLimitFields) {
		return errRelayCapacityRecord
	}
	for _, field := range relayCapacityLimitFields {
		if !relayCapacityDecimal(relayCapacityString(limits, field), true) {
			return errRelayCapacityRecord
		}
	}
	if hasTyping {
		budget, ok := typing.(map[string]any)
		if !ok || !relayCapacityFields(budget, []string{"typingEnabled", "maxWaiters", "maxConnections"}) {
			return errRelayCapacityRecord
		}
		enabled := relayCapacityString(budget, "typingEnabled")
		waiters := relayCapacityString(budget, "maxWaiters")
		connections := relayCapacityString(budget, "maxConnections")
		if !relayCapacityDecimal(waiters, false) || !relayCapacityDecimal(connections, false) {
			return errRelayCapacityRecord
		}
		w, _ := strconv.ParseUint(waiters, 10, 64)
		c, _ := strconv.ParseUint(connections, 10, 64)
		maximum, _ := strconv.ParseUint(relayCapacityString(limits, "maxConnections"), 10, 64)
		if !(enabled == "0" && w == 0 && c == 0 ||
			enabled == "1" && w >= 1 && w <= 1024 && c > w && c <= 1025 && c <= maximum) {
			return errRelayCapacityRecord
		}
	}
	if hasPreaccept {
		budget, ok := preaccept.(map[string]any)
		if !ok || !relayCapacityFields(budget, relayCapacityPreacceptFields) {
			return errRelayCapacityRecord
		}
		for _, field := range relayCapacityPreacceptFields {
			if !relayCapacityDecimal(relayCapacityString(budget, field), true) {
				return errRelayCapacityRecord
			}
		}
		p := func(field string) uint64 { return relayCapacityPlanNumber(plan, "preaccept", field) }
		l := func(field string) uint64 {
			v, _ := strconv.ParseUint(relayCapacityString(limits, field), 10, 64)
			return v
		}
		if p("maxCapabilities") > 100000 || p("maxRetainedEvents") > 100000 ||
			p("maxEventsPerCapability") > p("maxRetainedEvents") ||
			p("maxEnvelopeBytes") > 256*1024 || p("maxReservedBytes") < p("maxEnvelopeBytes") ||
			p("maxReservedBytes") > l("maxQueuedBytes") || p("maxTTLms") > l("messageTTLMs") ||
			p("maxTTLms") > uint64((30*24*time.Hour)/time.Millisecond) {
			return errRelayCapacityRecord
		}
	}
	for section, fields := range relayCapacityOperatorSections {
		node, ok := plan[section].(map[string]any)
		if section == "directConsent" {
			if _, present := node["filePreviewCapability"]; present {
				fields = append(append([]string{}, fields...), "filePreviewCapability")
			}
		}
		if !ok || !relayCapacityFields(node, fields) {
			return errRelayCapacityRecord
		}
		for _, field := range fields {
			value := relayCapacityString(node, field)
			switch {
			case section == "directConsent" && field == "policyDigest":
				if !relayCapacityHex(value, false) {
					return errRelayCapacityRecord
				}
			case section == "friendRequest" && field == "resolutions" ||
				section == "checkpoint" && field == "retainUntilRelease" ||
				section == "grantInactivity" && field == "trackGrantActivity" ||
				section == "directConsent" && (field == "readReceiptCapability" || field == "standbyCapability" || field == "fileGalleryCapability" || field == "filePreviewCapability"):
				if value != "0" && value != "1" {
					return errRelayCapacityRecord
				}
			default:
				zero := section == "attachments" && (field == "maxRetainedReservations" || field == "maxSenderRetained") ||
					section == "friendRequest" && field == "maxRetainedReservations" ||
					section == "pressure" && (field == "cpuLow" || field == "memoryLow")
				if !relayCapacityDecimal(value, !zero) {
					return errRelayCapacityRecord
				}
				if len(field) >= 2 && (field[len(field)-2:] == "Ms" || field[len(field)-2:] == "ms") &&
					relayCapacityPlanNumber(plan, section, field) > uint64((1<<63-1)/1000000) {
					return errRelayCapacityRecord
				}
				if strings.HasSuffix(strings.ToLower(field), "ms") &&
					relayCapacityPlanNumber(plan, section, field) > math.MaxInt64/uint64(time.Millisecond) {
					return errRelayCapacityRecord
				}
			}
		}
	}
	n := func(s, f string) uint64 { return relayCapacityPlanNumber(plan, s, f) }
	l := func(f string) uint64 { v, _ := strconv.ParseUint(relayCapacityString(limits, f), 10, 64); return v }
	if l("messageTTLMs") > 30*24*60*60*1000 {
		return errRelayCapacityRecord
	}
	if n("admission", "reservedMembers") > l("maxProfiles") ||
		n("directConsent", "filePreviewCapability") > n("directConsent", "fileGalleryCapability") ||
		n("sessions", "maxPending") > l("maxConnections") ||
		n("attachments", "maxFileBytes") > l("maxAttachmentBytes") ||
		n("attachments", "maxSenderReservedBytes") > l("maxAttachmentBytes") ||
		n("attachments", "maxReservations") > n("checkpoint", "maxAttachments") ||
		n("attachments", "maxRetainedReservations") > n("checkpoint", "maxAttachments") ||
		n("attachments", "maxSenderReservations") > n("attachments", "maxReservations") ||
		n("attachments", "maxSenderRetained") > n("attachments", "maxRetainedReservations") ||
		n("friendRequest", "maxEnvelopeBytes") > 256*1024 ||
		n("friendRequest", "maxReservedBytes") < n("friendRequest", "maxEnvelopeBytes") ||
		n("friendRequest", "maxReservedBytes") >= l("maxQueuedBytes") ||
		n("friendRequest", "maxReservations") > 100000 ||
		n("friendRequest", "maxRetainedReservations") > 100000 ||
		n("directConsent", "challengeTTLms") >= n("directConsent", "maxLeaseMs") ||
		n("directConsent", "maxLeaseMs") >= n("friendRequest", "maxTTLms") ||
		n("enrollment", "intentTTLms") >= n("enrollment", "grantTTLms") ||
		n("enrollment", "grantTTLms") > n("admission", "grantMaxLifetimeMs") ||
		n("rosterPublication", "maxStoredProfiles") < l("maxProfiles") ||
		n("signalPreKeys", "maxPerDevice") > n("signalPreKeys", "maxTotal") ||
		n("pressure", "cpuLow") >= n("pressure", "cpuHigh") || n("pressure", "cpuHigh") > 100 ||
		n("pressure", "memoryLow") >= n("pressure", "memoryHigh") || n("pressure", "memoryHigh") > 100 ||
		n("pressure", "diskLowBytes") >= n("pressure", "diskHighBytes") ||
		n("pressure", "intervalMs") < 1000 || n("pressure", "intervalMs") > 30000 ||
		n("checkpoint", "retainUntilRelease") != 1 ||
		n("grantInactivity", "trackGrantActivity") != 1 ||
		n("intakeControl", "maxResponseBytes") > n("friendRequest", "maxEnvelopeBytes") ||
		n("intakeControl", "maxResponseBytes") > l("maxQueuedBytes") ||
		n("grantInactivity", "drainMs") > l("messageTTLMs") {
		return errRelayCapacityRecord
	}
	const maxRetention = 30 * 24 * 60 * 60 * 1000
	for _, pair := range [][2]string{{"admission", "grantMaxLifetimeMs"}, {"friendRequest", "maxTTLms"},
		{"friendRequest", "codeMaxLifetimeMs"}, {"enrollment", "grantTTLms"}} {
		if n(pair[0], pair[1]) > maxRetention {
			return errRelayCapacityRecord
		}
	}
	return nil
}
