//go:build linux

package main

import (
	"context"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// This is a closed candidate for a permanent installed Server. Constructing it
// cannot provision the first broker budget or Host policy or authorize OPEN.
// The physical budget must be pinned in SQLite under the Host's witnessed
// first-generation operation before this policy can prepare an owner.
const (
	linuxCandidateQueueBytes    int64 = 128 << 20
	linuxCandidateEnvelopeBytes int64 = 256 << 10
	linuxCandidateQueueRecords  int64 = linuxCandidateQueueBytes / linuxCandidateEnvelopeBytes
)

func linuxStandaloneCandidateBrokerBudget(scope relaypolicy.FriendCodeScope) (relaypolicy.DeviceMailboxBrokerBudget, error) {
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		return relaypolicy.DeviceMailboxBrokerBudget{}, errRelayCapacityApplication
	}
	return relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream,
		MaxRecords:           linuxCandidateQueueRecords * 2,
		MaxBytes:             linuxCandidateQueueBytes + linuxCandidateQueueRecords*(relayBrokerMinPayloadCharge+relayBrokerMinMarkerCharge),
		PayloadOverheadBytes: relayBrokerMinPayloadCharge,
		MarkerBytes:          relayBrokerMinMarkerCharge}, nil
}

type linuxStandaloneCapacityCandidateInputs struct {
	scope                  relaypolicy.FriendCodeScope
	admission              relaypolicy.AdmissionPolicy
	maxConnections         int
	maxInFlight            int
	maxPausedResponseBytes int64
	maxFileBytes           int64
	maxAttachmentBytes     int64
	friendRequest          *relayFriendRequestPolicy
	signalPreKeys          *relaySignalPreKeyPolicy
	directConsent          *standaloneRelayDirectConsentPolicy
	rosterPublication      *relayRosterPublicationPolicy
	enrollment             *relayEnrollmentHTTPPolicy
	checkpoint             relayCheckpointWirePolicy
	pressure               relayPressurePolicy
	grantInactivity        relayGrantInactivityPolicy
}

// The ordinary startup path injects its restricted payload opener only after
// Host verification. The caller supplies checkpoint and pressure bindings.
// All numbers remain candidate ceilings until Host policy and
// installed qualification select and prove a complete operational policy.
func newLinuxStandaloneCapacityCandidate(in linuxStandaloneCapacityCandidateInputs) (standaloneRelayPolicy, error) {
	budget, err := linuxStandaloneCandidateBrokerBudget(in.scope)
	if err != nil || in.admission.Capacity.TotalProfiles <= 0 ||
		in.admission.Capacity.ReservedMembers <= 0 ||
		in.admission.Capacity.ReservedMembers != in.admission.Capacity.TotalProfiles ||
		in.admission.Grants.ActivePerProfile <= 0 || in.admission.Grants.ActivePerIssuer <= 0 ||
		in.admission.Grants.StoredRecords <= 0 || in.admission.Grants.StoredRecords > relayStartupMaxAuthorityRows ||
		in.admission.Grants.MaxLifetime <= 0 || in.admission.Grants.MaxLifetime > relayMaximumRetention ||
		in.admission.Capacity.TotalProfiles > relayStartupMaxAuthorityRows ||
		in.maxConnections <= 0 || in.maxConnections > relayStartupMaxAuthorityRows ||
		in.maxInFlight <= 0 || in.maxInFlight > 4096 ||
		in.maxPausedResponseBytes <= 0 || in.maxPausedResponseBytes > linuxCandidateEnvelopeBytes ||
		in.maxFileBytes <= 0 || in.maxFileBytes > in.maxAttachmentBytes ||
		in.maxAttachmentBytes <= 0 || in.maxAttachmentBytes > 2<<30 ||
		in.checkpoint.requirePaused == nil ||
		!validHexID(in.checkpoint.stateBinding, 64) || in.checkpoint.maxAttachments < 2 ||
		!in.checkpoint.retainUntilRelease || in.checkpoint.terminalOnly ||
		in.checkpoint.maxBrokerBytes < budget.MaxBytes || in.checkpoint.maxBrokerBytes > relayHostSafeInteger ||
		in.friendRequest == nil || in.friendRequest.issuance == nil || !in.friendRequest.resolutions ||
		in.signalPreKeys == nil || in.directConsent == nil || in.rosterPublication == nil ||
		in.enrollment == nil || !in.enrollment.valid(relayStartupMaxAuthorityRows) ||
		in.enrollment.admission != in.admission || in.pressure.sample == nil ||
		!in.pressure.valid() || in.grantInactivity.idle < time.Millisecond ||
		in.grantInactivity.drain < time.Millisecond || in.grantInactivity.drain > relayMaximumRetention ||
		in.grantInactivity.retirementAge() == 0 {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	selected := relayLedgerSessionAuthority(relayRequestSubmit | relayRequestReceive | relayDirectSend | relayDirectReceive)
	candidate := standaloneRelayPolicy{
		embeddedBroker: true,
		queue: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: linuxCandidateEnvelopeBytes,
			MaxReservedBytes: linuxCandidateQueueBytes, MaxReservations: linuxCandidateQueueRecords,
			MaxRetainedReservations: linuxCandidateQueueRecords, DeviceBrokerBudget: &budget},
		maxTTL: relayMaximumRetention, maxInFlight: in.maxInFlight,
		sessions: relaySessionLimits{MaxActive: in.maxConnections, MaxPending: in.maxConnections,
			ChallengeTTL: 10 * time.Second, SessionTTL: time.Minute},
		authorize: func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
			claim relaySessionClaim, required relayRequestScope, now time.Time) (relaySessionAuthority, error) {
			return selected(ctx, tx, scope, claim, required, relaySessionGrantSelection{}, now)
		},
		friendRequest: in.friendRequest, signalPreKeys: in.signalPreKeys,
		directConsent: in.directConsent, rosterPublication: in.rosterPublication,
		enrollment:         in.enrollment,
		operatorAccess:     &in.admission,
		intakeControl:      &relayIngressPausePolicy{maxResponseBytes: in.maxPausedResponseBytes},
		trackGrantActivity: true, grantInactivity: &in.grantInactivity,
		attachments: &standaloneRelayAttachmentPolicy{limits: relaypolicy.AttachmentLimits{
			MaxAttachmentBytes: in.maxFileBytes, MaxReservedBytes: in.maxAttachmentBytes,
			MaxReservations: in.checkpoint.maxAttachments, MaxRetainedReservations: in.checkpoint.maxAttachments,
			MaxSenderReservedBytes: in.maxAttachmentBytes, MaxSenderReservations: in.checkpoint.maxAttachments,
			MaxSenderRetained: in.checkpoint.maxAttachments, MaxTTL: relayMaximumRetention}},
		checkpoint: &in.checkpoint, resourcePressure: &in.pressure,
	}
	policy := copyRelayCapacityOwnerPolicy(candidate)
	if _, err := policy.consentMailboxPolicy(); err != nil {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	if !policy.rosterPublication.valid(relayStartupMaxAuthorityRows) ||
		policy.rosterPublication.maxStoredProfiles < in.admission.Capacity.TotalProfiles {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	physical, firstContact, err := relayBrokerBudgetPlan(in.scope, policy)
	if err != nil || !policy.validRetention() || firstContact == nil {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	_, firstBytes, err := firstContact.Capacity(physical.PayloadOverheadBytes, physical.MarkerBytes)
	if err != nil || firstBytes > in.checkpoint.maxBrokerBytes-physical.MaxBytes {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	return policy, nil
}

// linuxStandaloneCapacityOptions ties the closed broker bootstrap and managed
// owner to one copied candidate. It is not a policy source: the installed Host
// must still authenticate the process and every F/H/P/M/S/C prerequisite.
// No ordinary entry point calls this until an exact installed artifact and
// operator configuration are qualified.
func linuxStandaloneCapacityOptions(binding relayHostBinding, in linuxStandaloneCapacityCandidateInputs) (standaloneRuntimeOptions, error) {
	if !binding.valid() || in.scope.RelayID != binding.RelayID ||
		in.scope.GenerationID != binding.Generation {
		return standaloneRuntimeOptions{}, errRelayCapacityApplication
	}
	candidate, err := newLinuxStandaloneCapacityCandidate(in)
	if err != nil {
		return standaloneRuntimeOptions{}, errRelayCapacityApplication
	}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	expected, err := linuxStandaloneCandidateBrokerBudget(scope)
	if err != nil || candidate.queue.DeviceBrokerBudget == nil || *candidate.queue.DeviceBrokerBudget != expected {
		return standaloneRuntimeOptions{}, errRelayCapacityApplication
	}
	copy := copyRelayCapacityOwnerPolicy(candidate)
	return standaloneRuntimeOptions{bootstrapBrokerPolicy: &copy,
		startManagedCapacity: installedRelayCapacityStarter(copyRelayCapacityOwnerPolicy(copy))}, nil
}
