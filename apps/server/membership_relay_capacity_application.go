package main

import (
	"context"
	"database/sql"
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
	relayID, generation, policyDigest      string
	revision                               int64
	maxProfiles, maxConnections            int64
	maxAttachmentBytes, maxQueuedBytes     int64
	messageTTL                             time.Duration
	typingEnabled                          bool
	maxTypingWaiters, maxTypingConnections int64
}

type relayCapacityTypingBudget struct {
	enabled              bool
	waiters, connections int64
}

// Only an exact Host-authenticated operator plan may populate this budget.
// Absence in a legacy plan keeps typing unavailable.
func relayCapacityTypingBudgetFromPlan(plan, limits map[string]any) (relayCapacityTypingBudget, error) {
	if validateRelayCapacityOperatorPlan(plan, limits) != nil {
		return relayCapacityTypingBudget{}, errRelayCapacityApplication
	}
	section, present := plan["typing"]
	if !present {
		return relayCapacityTypingBudget{}, nil
	}
	typing := section.(map[string]any)
	waiters, errWaiters := strconv.ParseInt(relayCapacityString(typing, "maxWaiters"), 10, 64)
	connections, errConnections := strconv.ParseInt(relayCapacityString(typing, "maxConnections"), 10, 64)
	if errWaiters != nil || errConnections != nil {
		return relayCapacityTypingBudget{}, errRelayCapacityApplication
	}
	return relayCapacityTypingBudget{enabled: relayCapacityString(typing, "typingEnabled") == "1",
		waiters: waiters, connections: connections}, nil
}

func relayCapacitySnapshotFromQualifiedProof(proof *relayCapacityProofContent) (relayCapacitySnapshot, error) {
	if proof == nil {
		return relayCapacitySnapshot{}, errRelayCapacityApplication
	}
	snapshot, err := relayCapacitySnapshotFromPolicy(proof.record)
	if err != nil {
		return snapshot, err
	}
	if proof.typing != nil {
		snapshot.typingEnabled = proof.typing.enabled
		snapshot.maxTypingWaiters = proof.typing.waiters
		snapshot.maxTypingConnections = proof.typing.connections
	}
	return snapshot, nil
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
		base.ReservedMembers > base.TotalProfiles {
		return relaypolicy.Capacity{}, errRelayCapacityApplication
	}
	membersOnly := base.ReservedMembers == base.TotalProfiles
	base.TotalProfiles = min(base.TotalProfiles, int(s.maxProfiles))
	if membersOnly {
		// A member-only policy remains member-only when the Host lowers its
		// total capacity. Retaining the old reservation would reject a safe
		// reduction and prevent the Relay from reopening.
		base.ReservedMembers = base.TotalProfiles
	} else if base.ReservedMembers > base.TotalProfiles {
		return relaypolicy.Capacity{}, errRelayCapacityApplication
	}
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

// withQualifiedCapacity returns an independent policy for a previously
// authenticated Host snapshot. The caller still owns proof and lineage checks.
// Existing broker budgets are physical ceilings and are never repinned here.
func (policy standaloneRelayPolicy) withQualifiedCapacity(s relayCapacitySnapshot) (standaloneRelayPolicy, error) {
	if policy.volatileBroker || s.maxQueuedBytes <= 0 || s.maxAttachmentBytes <= 0 ||
		s.relayID == "" || s.generation == "" ||
		!(s.typingEnabled && s.maxTypingWaiters >= 1 && s.maxTypingWaiters <= 1024 &&
			s.maxTypingConnections > s.maxTypingWaiters && s.maxTypingConnections <= 1025 &&
			s.maxTypingConnections <= s.maxConnections ||
			!s.typingEnabled && s.maxTypingWaiters == 0 && s.maxTypingConnections == 0) {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	var err error
	policy.sessions, err = s.activeSessionLimit(policy.sessions)
	if err != nil {
		return standaloneRelayPolicy{}, err
	}
	policy.maxTTL, err = s.retentionForNewMessage(policy.maxTTL)
	if err != nil {
		return standaloneRelayPolicy{}, err
	}
	if policy.operatorAccess != nil {
		copy := *policy.operatorAccess
		copy.Capacity, err = s.admissionCapacity(copy.Capacity)
		if err != nil {
			return standaloneRelayPolicy{}, err
		}
		policy.operatorAccess = &copy
	}
	if policy.enrollment != nil {
		copy := *policy.enrollment
		copy.admission.Capacity, err = s.admissionCapacity(copy.admission.Capacity)
		if err != nil {
			return standaloneRelayPolicy{}, err
		}
		policy.enrollment = &copy
	}
	if policy.friendRequest != nil {
		copy := *policy.friendRequest
		copy.maxTTL = min(copy.maxTTL, s.messageTTL)
		policy.friendRequest = &copy
	}
	if policy.attachments != nil {
		copy := *policy.attachments
		copy.limits.MaxTTL = min(copy.limits.MaxTTL, s.messageTTL)
		policy.attachments = &copy
	}
	copy := s
	policy.qualifiedCapacity = &copy
	return policy, nil
}

func (s relayCapacitySnapshot) checkAdditionalQueuedBytes(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, additional int64, full error) error {
	used, err := relaypolicy.ChargedRelayQueuedBytes(ctx, tx, scope)
	if err != nil {
		return err
	}
	if !s.allowsQueuedBytes(used, additional) {
		return full
	}
	return nil
}

func relayCapacityCheckNewQueued(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	s *relayCapacitySnapshot, additional int64, full error, base relaypolicy.CheckNewGrantWork) relaypolicy.CheckNewGrantWork {
	if s == nil {
		return base
	}
	return func(sender, recipient string) error {
		if base != nil {
			if err := base(sender, recipient); err != nil {
				return err
			}
		}
		return s.checkAdditionalQueuedBytes(ctx, tx, scope, additional, full)
	}
}
