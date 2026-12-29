package main

import (
	"context"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The checkpoint binding and pause predicate come from the verified launch.
// Numeric policy values come solely from the exact process-bound operator plan.
type relayCapacityOperatorCapabilities struct {
	checkpointBinding string
	requirePaused     func(relayHostBinding) error
}

func relayCapacityOperatorPolicy(scope relaypolicy.FriendCodeScope, launch *relayCapacityLaunchPlan,
	cap relayCapacityOperatorCapabilities) (standaloneRelayPolicy, error) {
	if launch == nil || !relayCapacityHex(scope.RelayID, false) || !relayCapacityHex(scope.GenerationID, false) ||
		!relayCapacityHex(cap.checkpointBinding, false) || cap.requirePaused == nil ||
		validateRelayCapacityOperatorPlan(launch.plan, launch.limits) != nil {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	p, l, budgets := launch.plan, launch.limits, launch.brokerBudgets
	n := func(section, field string) int64 { return int64(relayCapacityPlanNumber(p, section, field)) }
	ln := func(field string) int64 { v, _ := strconv.ParseInt(relayCapacityString(l, field), 10, 64); return v }
	flag := func(section, field string) bool { return n(section, field) == 1 }
	device, ok := budgets["device"].(map[string]any)
	if !ok {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	dn := func(field string) int64 {
		v, _ := strconv.ParseInt(relayCapacityString(device, field), 10, 64)
		return v
	}
	stream, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil || relayCapacityString(device, "streamID") != stream ||
		ln("maxQueuedBytes") <= n("friendRequest", "maxReservedBytes") || dn("maxRecords") <= 0 ||
		dn("maxBytes") <= dn("payloadOverheadBytes") || dn("markerBytes") <= 0 {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	budget := relaypolicy.DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: dn("maxRecords"),
		MaxBytes: dn("maxBytes"), PayloadOverheadBytes: dn("payloadOverheadBytes"), MarkerBytes: dn("markerBytes")}
	queueBytes := ln("maxQueuedBytes") - n("friendRequest", "maxReservedBytes")
	envelope := min(relayBrokerEnvelopeCeiling, queueBytes, budget.MaxBytes-budget.PayloadOverheadBytes)
	if envelope < n("intakeControl", "maxResponseBytes") {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	admission := relaypolicy.AdmissionPolicy{Capacity: relaypolicy.Capacity{TotalProfiles: int(ln("maxProfiles")), ReservedMembers: int(n("admission", "reservedMembers"))},
		Grants: relaypolicy.GrantLimits{ActivePerProfile: int(n("admission", "activePerProfile")), ActivePerIssuer: int(n("admission", "activePerIssuer")),
			StoredRecords: int(n("admission", "storedRecords")), MaxLifetime: time.Duration(n("admission", "grantMaxLifetimeMs")) * time.Millisecond}}
	// Invitations are bounded by the signed v2 plan instead of acquiring an
	// independent, unversioned policy. The same verified capacity choices bound
	// retained invitations, issuers, roster freshness and per-minute ingress.
	invitation := &relayInvitationPolicy{maxStored: admission.Grants.StoredRecords,
		maxOutstandingPerIssuer: min(admission.Grants.ActivePerIssuer, admission.Grants.StoredRecords),
		maxLifetime: min(time.Duration(n("friendRequest", "codeMaxLifetimeMs"))*time.Millisecond,
			admission.Grants.MaxLifetime),
		maxRosterWindow: time.Duration(n("rosterPublication", "maxWindowMs")) * time.Millisecond,
		rates: relayRequestRateLimits{authTotal: int(ln("maxProfiles")), authIP: int(ln("maxProfiles")),
			contactTotal: int(n("friendRequest", "maxReservations")),
			contactIP:    min(int(ln("maxProfiles")), int(n("friendRequest", "maxReservations"))),
			newProfile:   admission.Grants.ActivePerIssuer, newDevice: admission.Grants.ActivePerProfile}}
	friend := &relayFriendRequestPolicy{limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: n("friendRequest", "maxEnvelopeBytes"),
		MaxReservedBytes: n("friendRequest", "maxReservedBytes"), MaxReservations: n("friendRequest", "maxReservations"),
		MaxRetainedReservations: n("friendRequest", "maxRetainedReservations")}, maxTTL: time.Duration(n("friendRequest", "maxTTLms")) * time.Millisecond,
		resolutions: flag("friendRequest", "resolutions"), issuance: &relaypolicy.FriendCodeLimits{MaxStoredCodes: int(n("friendRequest", "maxStoredCodes")),
			MaxUsesPerCode: int(n("friendRequest", "maxUsesPerCode")), MaxLifetime: time.Duration(n("friendRequest", "codeMaxLifetimeMs")) * time.Millisecond}}
	var preaccept *relaypolicy.OpaqueFriendLimits
	if _, present := p["preaccept"]; present {
		preaccept = &relaypolicy.OpaqueFriendLimits{MaxCapabilities: n("preaccept", "maxCapabilities"),
			MaxRetainedEvents:      n("preaccept", "maxRetainedEvents"),
			MaxEventsPerCapability: n("preaccept", "maxEventsPerCapability"),
			MaxEnvelopeBytes:       n("preaccept", "maxEnvelopeBytes"),
			MaxReservedBytes:       n("preaccept", "maxReservedBytes"),
			MaxLifetime:            time.Duration(n("preaccept", "maxTTLms")) * time.Millisecond}
	}
	consent := &standaloneRelayDirectConsentPolicy{maxOffers: int(n("directConsent", "maxOffers")),
		limits: relayDirectConsentLimits{maxPairs: int(n("directConsent", "maxPairs")), challengeTTL: time.Duration(n("directConsent", "challengeTTLms")) * time.Millisecond,
			maxLease: time.Duration(n("directConsent", "maxLeaseMs")) * time.Millisecond, policy: relayCapacityString(p["directConsent"].(map[string]any), "policyDigest")},
		sibling: &relaySiblingConsentHTTPPolicy{maxCollections: int(n("directConsent", "siblingMaxCollections")),
			collectionTTL: time.Duration(n("directConsent", "siblingCollectionTTLms")) * time.Millisecond},
		readReceiptCapability: flag("directConsent", "readReceiptCapability"), standbyCapability: flag("directConsent", "standbyCapability"),
		fileGalleryCapability: flag("directConsent", "fileGalleryCapability"),
		filePreviewCapability: flag("directConsent", "filePreviewCapability")}
	selected := relayLedgerSessionAuthority(relayRequestSubmit | relayRequestReceive | relayDirectSend | relayDirectReceive)
	policy := standaloneRelayPolicy{embeddedBroker: true,
		queue: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: envelope, MaxReservedBytes: queueBytes,
			MaxReservations: budget.MaxRecords, MaxRetainedReservations: budget.MaxRecords, DeviceBrokerBudget: &budget},
		maxTTL: time.Duration(ln("messageTTLMs")) * time.Millisecond, maxInFlight: int(n("sessions", "maxInFlight")),
		sessions: relaySessionLimits{MaxActive: int(ln("maxConnections")), MaxPending: int(n("sessions", "maxPending")),
			ChallengeTTL: 10 * time.Second, SessionTTL: time.Minute},
		authorize: func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
			claim relaySessionClaim, required relayRequestScope, now time.Time) (relaySessionAuthority, error) {
			return selected(ctx, tx, scope, claim, required, relaySessionGrantSelection{}, now)
		},
		friendRequest: friend, preaccept: preaccept, signalPreKeys: &relaySignalPreKeyPolicy{maxTotal: int(n("signalPreKeys", "maxTotal")), maxPerDevice: int(n("signalPreKeys", "maxPerDevice"))},
		directConsent: consent, rosterPublication: &relayRosterPublicationPolicy{maxWindow: time.Duration(n("rosterPublication", "maxWindowMs")) * time.Millisecond,
			maxStoredProfiles: int(n("rosterPublication", "maxStoredProfiles"))},
		enrollment: &relayEnrollmentHTTPPolicy{intentTTL: time.Duration(n("enrollment", "intentTTLms")) * time.Millisecond,
			grantTTL: time.Duration(n("enrollment", "grantTTLms")) * time.Millisecond, maxPending: int(n("enrollment", "maxPending")),
			maxPerSession: int(n("enrollment", "maxPerSession")), admission: admission},
		operatorAccess: &admission, invitePolicy: invitation,
		intakeControl:      &relayIngressPausePolicy{maxResponseBytes: n("intakeControl", "maxResponseBytes")},
		trackGrantActivity: true, grantInactivity: &relayGrantInactivityPolicy{idle: time.Duration(n("grantInactivity", "idleMs")) * time.Millisecond,
			drain: time.Duration(n("grantInactivity", "drainMs")) * time.Millisecond},
		attachments: &standaloneRelayAttachmentPolicy{limits: relaypolicy.AttachmentLimits{MaxAttachmentBytes: n("attachments", "maxFileBytes"),
			MaxReservedBytes: ln("maxAttachmentBytes"), MaxReservations: n("attachments", "maxReservations"),
			MaxRetainedReservations: n("attachments", "maxRetainedReservations"), MaxSenderReservedBytes: n("attachments", "maxSenderReservedBytes"),
			MaxSenderReservations: n("attachments", "maxSenderReservations"), MaxSenderRetained: n("attachments", "maxSenderRetained"),
			MaxTTL: time.Duration(ln("messageTTLMs")) * time.Millisecond}},
		checkpoint: &relayCheckpointWirePolicy{stateBinding: cap.checkpointBinding, maxAttachments: n("checkpoint", "maxAttachments"),
			maxBrokerBytes: n("checkpoint", "maxBrokerBytes"), retainUntilRelease: true, requireHostPaused: cap.requirePaused,
			requirePaused: func(binding relayHostBinding) error {
				if !binding.valid() || binding.RelayID != scope.RelayID || binding.Generation != scope.GenerationID {
					return errRelayCheckpointWireDenied
				}
				return nil
			}},
		resourcePressure: &relayPressurePolicy{cpuHigh: uint8(n("pressure", "cpuHigh")), cpuLow: uint8(n("pressure", "cpuLow")),
			memoryHigh: uint8(n("pressure", "memoryHigh")), memoryLow: uint8(n("pressure", "memoryLow")),
			diskLow: uint64(n("pressure", "diskLowBytes")), diskHigh: uint64(n("pressure", "diskHighBytes")),
			interval: time.Duration(n("pressure", "intervalMs")) * time.Millisecond},
	}
	if !policy.validRetention() || !invitation.valid(relayStartupMaxAuthorityRows) ||
		!policy.resourcePressure.valid() || policy.grantInactivity.retirementAge() == 0 ||
		!policy.enrollment.valid(relayStartupMaxAuthorityRows) ||
		!policy.rosterPublication.valid(relayStartupMaxAuthorityRows) ||
		policy.sessions.MaxPending > policy.sessions.MaxActive ||
		policy.intakeControl.maxResponseBytes > relayMailboxCiphertextLimit {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	if _, err := policy.consentMailboxPolicy(); err != nil {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	physical, first, err := relayBrokerBudgetPlan(scope, policy)
	if err != nil || physical != budget || first == nil ||
		first.MaxEnvelopeBytes != friend.limits.MaxEnvelopeBytes || first.MaxReservedBytes != friend.limits.MaxReservedBytes ||
		first.MaxReservations != friend.limits.MaxReservations || first.MaxRetainedReservations != friend.limits.MaxRetainedReservations ||
		first.Resolutions != friend.resolutions {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	_, firstBytes, err := first.Capacity(budget.PayloadOverheadBytes, budget.MarkerBytes)
	if err != nil || budget.MaxBytes > policy.checkpoint.maxBrokerBytes ||
		firstBytes > policy.checkpoint.maxBrokerBytes-budget.MaxBytes ||
		policy.maxInFlight > 4096 || admission.Capacity.TotalProfiles > relayStartupMaxAuthorityRows ||
		admission.Grants.StoredRecords > relayStartupMaxAuthorityRows ||
		policy.sessions.MaxActive > relayStartupMaxAuthorityRows ||
		consent.maxOffers > relayStartupMaxAuthorityRows || consent.limits.maxPairs > relayStartupMaxAuthorityRows ||
		policy.signalPreKeys.maxTotal > relayStartupMaxAuthorityRows {
		return standaloneRelayPolicy{}, errRelayCapacityApplication
	}
	return copyRelayCapacityOwnerPolicy(policy), nil
}
