package main

import (
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Only an exact Host-signed F7 lease may expand this one issuer call's retained
// per-request slots. The ordinary F6 limits pointer is never modified. The
// existing durable ledger still counts old, expired and revoked bearers.
func friendDecisionV7HolderLimits(approved relaypolicy.OpaqueFriendLimits,
	lease relayFriendDecisionV7HolderLease, actualAudience int,
) (relaypolicy.OpaqueFriendLimits, error) {
	var denied relaypolicy.OpaqueFriendLimits
	b := lease.Budget
	if !b.valid() || b.AudienceCount != actualAudience ||
		approved.MaxCapabilitiesPerRequest < 3 ||
		approved.MaxCapabilities < b.MaxCapabilitiesPerRequest ||
		approved.MaxEventsPerCapability < b.MaxEventsPerCapability ||
		approved.MaxEnvelopeBytes < b.MaxEnvelopeBytes ||
		approved.MaxReservedBytes < b.MaxReservedBytes ||
		approved.MaxRetainedEvents < b.MaxCapabilitiesPerRequest*b.MaxEventsPerCapability ||
		approved.MaxLifetime < time.Duration(b.MaxCapabilityLifetimeMS)*time.Millisecond {
		return denied, errRelaySessionDenied
	}
	bounded := approved
	bounded.MaxCapabilitiesPerRequest = b.MaxCapabilitiesPerRequest
	bounded.MaxEventsPerCapability = b.MaxEventsPerCapability
	bounded.MaxEnvelopeBytes = b.MaxEnvelopeBytes
	bounded.MaxReservedBytes = b.MaxReservedBytes
	bounded.MaxLifetime = time.Duration(b.MaxCapabilityLifetimeMS) * time.Millisecond
	return bounded, nil
}
