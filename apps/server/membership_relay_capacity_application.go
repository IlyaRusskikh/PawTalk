package main

import (
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// relayCapacitySnapshot is an immutable value extracted only after the Host
// proof, Server projection and runtime lineage have been verified. The parser
// below checks selected fields and bounds only: the caller must first verify
// the complete policy, including all required P fields and Host authenticity.
type relayCapacitySnapshot struct {
	relayID, generation, policyDigest  string
	revision                           int64
	maxProfiles, maxConnections        int64
	maxAttachmentBytes, maxQueuedBytes int64
	messageTTL                         time.Duration
}

var errRelayCapacityApplication = errors.New("invalid qualified Relay capacity")

func relayCapacitySnapshotFromPolicy(policy map[string]any) (relayCapacitySnapshot, error) {
	var result relayCapacitySnapshot
	limits, ok := policy["limits"].(map[string]any)
	if !ok || !relayCapacityFields(limits, relayCapacityLimitFields) ||
		!relayCapacityHex(relayCapacityString(policy, "relayID"), false) ||
		!relayCapacityHex(relayCapacityString(policy, "relayGeneration"), false) ||
		!relayCapacityHex(relayCapacityString(policy, "policyDigest"), false) ||
		!relayCapacityDecimal(relayCapacityString(policy, "capacityRevision"), true) {
		return result, errRelayCapacityApplication
	}
	values := [5]int64{}
	for i, field := range relayCapacityLimitFields {
		value := relayCapacityString(limits, field)
		if !relayCapacityDecimal(value, true) {
			return result, errRelayCapacityApplication
		}
		values[i], _ = strconv.ParseInt(value, 10, 64)
	}
	// Existing Relay retention and integer boundaries are absolute code safety
	// limits. Candidate EAR-20 presets do not establish qualified maxima.
	if values[0] > int64(int(^uint(0)>>1)) || values[1] > int64(int(^uint(0)>>1)) ||
		values[4] > relayMaximumRetention.Milliseconds() {
		return result, errRelayCapacityApplication
	}
	result.relayID = relayCapacityString(policy, "relayID")
	result.generation = relayCapacityString(policy, "relayGeneration")
	result.policyDigest = relayCapacityString(policy, "policyDigest")
	result.revision, _ = strconv.ParseInt(relayCapacityString(policy, "capacityRevision"), 10, 64)
	result.maxProfiles, result.maxConnections = values[0], values[1]
	result.maxAttachmentBytes, result.maxQueuedBytes = values[2], values[3]
	result.messageTTL = time.Duration(values[4]) * time.Millisecond
	return result, nil
}

func (s relayCapacitySnapshot) admissionCapacity(base relaypolicy.Capacity) (relaypolicy.Capacity, error) {
	if s.maxProfiles <= 0 || base.TotalProfiles <= 0 || base.ReservedMembers < 0 ||
		base.ReservedMembers > base.TotalProfiles || int64(base.ReservedMembers) > s.maxProfiles {
		return relaypolicy.Capacity{}, errRelayCapacityApplication
	}
	base.TotalProfiles = min(base.TotalProfiles, int(s.maxProfiles))
	return base, nil
}

func (s relayCapacitySnapshot) activeSessionLimit(base relaySessionLimits) (relaySessionLimits, error) {
	if s.maxConnections <= 0 || base.MaxActive <= 0 || base.MaxPending <= 0 {
		return relaySessionLimits{}, errRelayCapacityApplication
	}
	base.MaxActive = min(base.MaxActive, int(s.maxConnections))
	base.MaxPending = min(base.MaxPending, int(s.maxConnections))
	return base, nil
}

// Active and pending sessions consume the same configured connection budget.
// Both counts must be sampled under the session runtime's admission lock;
// narrowing MaxActive and MaxPending independently is not sufficient.
func (s relayCapacitySnapshot) allowsConnection(active, pending int64) bool {
	return s.maxConnections > 0 && active >= 0 && pending >= 0 &&
		active < s.maxConnections && pending < s.maxConnections-active
}

// This only guards new logical reservations. Existing objects remain readable
// when an operator lowers a limit below current usage. The caller must compute
// usage from all relevant stores in one serialized admission operation.
func relayCapacityAllowsAdditional(limit, used, additional int64) bool {
	return limit > 0 && used >= 0 && additional > 0 && used <= limit-additional
}

func (s relayCapacitySnapshot) allowsQueuedBytes(used, additional int64) bool {
	return relayCapacityAllowsAdditional(s.maxQueuedBytes, used, additional)
}

func (s relayCapacitySnapshot) allowsAttachmentBytes(used, additional int64) bool {
	return relayCapacityAllowsAdditional(s.maxAttachmentBytes, used, additional)
}

func (s relayCapacitySnapshot) retentionForNewMessage(base time.Duration) (time.Duration, error) {
	if base < time.Millisecond || base > relayMaximumRetention || s.messageTTL < time.Millisecond ||
		s.messageTTL > relayMaximumRetention {
		return 0, errRelayCapacityApplication
	}
	return min(base, s.messageTTL), nil
}
