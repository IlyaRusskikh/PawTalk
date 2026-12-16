//go:build linux

package main

import (
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func linuxCandidateTestInputs() linuxStandaloneCapacityCandidateInputs {
	in := linuxStandaloneCapacityCandidateInputs{
		scope: relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)},
		admission: relaypolicy.AdmissionPolicy{Capacity: relaypolicy.Capacity{TotalProfiles: 50, ReservedMembers: 50},
			Grants: relaypolicy.GrantLimits{ActivePerProfile: 1, ActivePerIssuer: 50,
				StoredRecords: 500, MaxLifetime: 30 * 24 * time.Hour}},
		maxConnections: 25, maxInFlight: 8, maxPausedResponseBytes: 32 << 10,
		maxFileBytes:       100_000_000,
		maxAttachmentBytes: 2_000_000_000,
		grantInactivity:    relayGrantInactivityPolicy{idle: 90 * 24 * time.Hour, drain: 24 * time.Hour},
		checkpoint: relayCheckpointWirePolicy{stateBinding: strings.Repeat("c", 64),
			maxAttachments: 8, maxBrokerBytes: 256 << 20, retainUntilRelease: true,
			requirePaused: func(relayHostBinding) error { return nil }},
		pressure: relayPressurePolicy{cpuHigh: 80, cpuLow: 60, memoryHigh: 80, memoryLow: 60,
			diskLow: 64 << 20, diskHigh: 128 << 20, interval: time.Second,
			sample: func() (relayPressureSample, error) { return relayPressureSample{}, nil }},
	}
	in.friendRequest = &relayFriendRequestPolicy{limits: relaypolicy.FriendRequestQueueLimits{
		MaxEnvelopeBytes: 32 << 10, MaxReservedBytes: 1 << 20,
		MaxReservations: 32, MaxRetainedReservations: 64},
		maxTTL: time.Hour, resolutions: true,
		issuance: &relaypolicy.FriendCodeLimits{MaxStoredCodes: 64, MaxUsesPerCode: 1, MaxLifetime: 30 * time.Minute}}
	in.signalPreKeys = &relaySignalPreKeyPolicy{maxTotal: 256, maxPerDevice: 16}
	in.directConsent = &standaloneRelayDirectConsentPolicy{maxOffers: 64,
		sibling: &relaySiblingConsentHTTPPolicy{maxCollections: 8, collectionTTL: time.Minute},
		limits: relayDirectConsentLimits{maxPairs: 64, challengeTTL: 15 * time.Second,
			maxLease: 5 * time.Minute, policy: strings.Repeat("d", 64)}}
	in.rosterPublication = &relayRosterPublicationPolicy{maxWindow: 10 * time.Minute, maxStoredProfiles: 50}
	in.enrollment = &relayEnrollmentHTTPPolicy{intentTTL: time.Minute, grantTTL: time.Hour,
		maxPending: 100, maxPerSession: 1, admission: in.admission}
	return in
}

func TestLinuxStandaloneCapacityCandidateKeepsPhysicalBudgetSeparate(t *testing.T) {
	in := linuxCandidateTestInputs()
	policy, err := newLinuxStandaloneCapacityCandidate(in)
	if err != nil {
		t.Fatal(err)
	}
	if !policy.embeddedBroker || policy.volatileBroker || policy.qualifiedCapacity != nil ||
		policy.openEmbeddedPayload != nil || policy.checkpoint == nil || policy.resourcePressure == nil ||
		policy.operatorAccess == nil || policy.directRoute != nil || policy.authorize == nil ||
		policy.friendRequest == nil || policy.signalPreKeys == nil || policy.directConsent == nil ||
		policy.rosterPublication == nil || policy.enrollment == nil ||
		policy.queue.DeviceBrokerBudget == nil || policy.attachments == nil ||
		policy.intakeControl == nil || policy.intakeControl.maxResponseBytes != in.maxPausedResponseBytes ||
		!policy.trackGrantActivity || policy.grantInactivity == nil ||
		policy.grantInactivity.retirementAge() != in.grantInactivity.retirementAge() || !policy.validRetention() {
		t.Fatal("candidate lost a required permanent owner prerequisite")
	}
	if policy.operatorAccess.Capacity.ReservedMembers != policy.operatorAccess.Capacity.TotalProfiles {
		t.Fatal("candidate admitted external profiles by default")
	}
	if policy.attachments.limits.MaxReservations != in.checkpoint.maxAttachments ||
		policy.attachments.limits.MaxRetainedReservations != in.checkpoint.maxAttachments ||
		policy.attachments.limits.MaxReservedBytes != in.maxAttachmentBytes ||
		policy.attachments.limits.MaxAttachmentBytes != in.maxFileBytes {
		t.Fatal("attachment item count and byte ceiling diverged from checkpoint")
	}
	budget, err := linuxStandaloneCandidateBrokerBudget(in.scope)
	if err != nil || *policy.queue.DeviceBrokerBudget != budget ||
		policy.queue.MaxReservedBytes != 128<<20 || policy.queue.MaxEnvelopeBytes != 256<<10 ||
		budget.MaxBytes <= policy.queue.MaxReservedBytes {
		t.Fatalf("candidate physical and logical queue budgets diverged: %+v, %v", budget, err)
	}
	in.admission.Capacity.TotalProfiles = 1
	if policy.operatorAccess.Capacity.TotalProfiles != 50 {
		t.Fatal("caller mutation changed frozen candidate admission")
	}
	if _, _, err := relayBrokerBudgetPlan(in.scope, policy); err != nil {
		t.Fatalf("candidate broker plan invalid: %v", err)
	}
	snapshot := relayCapacitySnapshot{relayID: in.scope.RelayID, generation: in.scope.GenerationID,
		policyDigest: strings.Repeat("e", 64), revision: 1, maxProfiles: 50,
		maxConnections: 20, maxAttachmentBytes: 1_000_000_000,
		maxQueuedBytes: 64 << 20, messageTTL: 14 * 24 * time.Hour}
	narrowed, err := policy.withQualifiedCapacity(snapshot)
	if err != nil || narrowed.queue.DeviceBrokerBudget == nil ||
		*narrowed.queue.DeviceBrokerBudget != budget || narrowed.sessions.MaxActive != 20 ||
		narrowed.operatorAccess.Capacity.TotalProfiles != 50 ||
		policy.operatorAccess.Capacity.TotalProfiles != 50 {
		t.Fatalf("forward capacity revision changed physical budget or base policy: %v", err)
	}
}

func TestLinuxStandaloneCapacityCandidateRejectsMissingInstalledPrerequisites(t *testing.T) {
	checks := []struct {
		name   string
		change func(*linuxStandaloneCapacityCandidateInputs)
	}{
		{"no checkpoint pause", func(in *linuxStandaloneCapacityCandidateInputs) { in.checkpoint.requirePaused = nil }},
		{"foreign checkpoint binding", func(in *linuxStandaloneCapacityCandidateInputs) { in.checkpoint.stateBinding = "bad" }},
		{"no pressure sample", func(in *linuxStandaloneCapacityCandidateInputs) { in.pressure.sample = nil }},
		{"external admission", func(in *linuxStandaloneCapacityCandidateInputs) { in.admission.Capacity.ReservedMembers = 49 }},
		{"no connection bound", func(in *linuxStandaloneCapacityCandidateInputs) { in.maxConnections = 0 }},
		{"no paused response bound", func(in *linuxStandaloneCapacityCandidateInputs) { in.maxPausedResponseBytes = 0 }},
		{"no attachment bound", func(in *linuxStandaloneCapacityCandidateInputs) { in.maxAttachmentBytes = 0 }},
		{"file exceeds aggregate", func(in *linuxStandaloneCapacityCandidateInputs) { in.maxFileBytes = in.maxAttachmentBytes + 1 }},
		{"checkpoint may resume early", func(in *linuxStandaloneCapacityCandidateInputs) { in.checkpoint.retainUntilRelease = false }},
		{"no friend requests", func(in *linuxStandaloneCapacityCandidateInputs) { in.friendRequest = nil }},
		{"no consent", func(in *linuxStandaloneCapacityCandidateInputs) { in.directConsent = nil }},
		{"no inactivity drain", func(in *linuxStandaloneCapacityCandidateInputs) { in.grantInactivity.drain = 0 }},
		{"no enrollment", func(in *linuxStandaloneCapacityCandidateInputs) { in.enrollment = nil }},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			in := linuxCandidateTestInputs()
			check.change(&in)
			if _, err := newLinuxStandaloneCapacityCandidate(in); err == nil {
				t.Fatal("unqualified permanent candidate accepted")
			}
		})
	}
}

func TestLinuxStandaloneCapacityOptionsPairOneClosedCandidate(t *testing.T) {
	in := linuxCandidateTestInputs()
	binding := relayHostBinding{Project: "pawtalk-111111111111", RelayID: in.scope.RelayID,
		Generation: in.scope.GenerationID, RuntimeID: strings.Repeat("f", 32)}
	options, err := linuxStandaloneCapacityOptions(binding, in)
	if err != nil || options.bootstrapBrokerPolicy == nil || options.startManagedCapacity == nil ||
		options.requireRelay || options.bootstrapBrokerPolicy.openEmbeddedPayload != nil {
		t.Fatalf("closed ordinary capacity plan was not paired: %v", err)
	}
	in.admission.Capacity.TotalProfiles = 1
	in.friendRequest.limits.MaxReservations = 1
	if options.bootstrapBrokerPolicy.operatorAccess.Capacity.TotalProfiles != 50 ||
		options.bootstrapBrokerPolicy.friendRequest.limits.MaxReservations != 32 {
		t.Fatal("caller mutation changed pinned bootstrap policy")
	}
	if _, err := linuxStandaloneCapacityOptions(binding, in); err == nil {
		t.Fatal("changed admission accepted for managed ordinary startup")
	}
	binding.Generation = strings.Repeat("e", 64)
	if _, err := linuxStandaloneCapacityOptions(binding, linuxCandidateTestInputs()); err == nil {
		t.Fatal("another generation reused the candidate physical budget")
	}
}
