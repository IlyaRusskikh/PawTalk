package main

import (
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionV7HolderLimitsCannotExpandUnapprovedHostCapacity(t *testing.T) {
	lease := relayFriendDecisionV7HolderLease{Budget: relayFriendDecisionV7LeaseBudget{
		AudienceCount: 17, MaxCapabilitiesPerRequest: 37, MaxEventsPerCapability: 16,
		MaxEnvelopeBytes: 3072, MaxReservedBytes: 37 * 16 * 3072, MaxCapabilityLifetimeMS: 900000}}
	approved := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 100,
		MaxCapabilitiesPerRequest: 3, MaxRetainedEvents: 1000, MaxEventsPerCapability: 20,
		MaxEnvelopeBytes: 4096, MaxReservedBytes: 2 << 20, MaxLifetime: time.Hour}
	bounded, err := friendDecisionV7HolderLimits(approved, lease, 17)
	if err != nil || bounded.MaxCapabilitiesPerRequest != 37 || bounded.MaxReservedBytes != lease.Budget.MaxReservedBytes ||
		bounded.MaxLifetime != 15*time.Minute || approved.MaxCapabilitiesPerRequest != 3 {
		t.Fatalf("F7-only bounded copy = %+v, %v; v6 = %+v", bounded, err, approved)
	}
	if _, err = friendDecisionV7HolderLimits(approved, lease, 16); err == nil {
		t.Fatal("wrong signed audience admitted")
	}
	for _, mutation := range []func(*relaypolicy.OpaqueFriendLimits){
		func(l *relaypolicy.OpaqueFriendLimits) { l.MaxCapabilities = 36 },
		func(l *relaypolicy.OpaqueFriendLimits) { l.MaxRetainedEvents = 591 },
		func(l *relaypolicy.OpaqueFriendLimits) { l.MaxEnvelopeBytes = 3071 },
		func(l *relaypolicy.OpaqueFriendLimits) { l.MaxReservedBytes = lease.Budget.MaxReservedBytes - 1 },
		func(l *relaypolicy.OpaqueFriendLimits) { l.MaxLifetime = 14 * time.Minute },
	} {
		changed := approved
		mutation(&changed)
		if _, err = friendDecisionV7HolderLimits(changed, lease, 17); err == nil {
			t.Fatal("F7 lease enlarged missing Host capacity")
		}
	}
}
