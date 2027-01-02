package main

import (
	"context"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestF8QALiveBrokerSelectionDoesNotCloseEarlierProtocol(t *testing.T) {
	limits := &relaypolicy.OpaqueFriendLimits{MaxCapabilities: 64}
	exchange := func(context.Context, []byte) ([]byte, error) { return nil, nil }
	for _, protocol := range []int{3, 4, 5, 6, 7} {
		if selectedF8LiveBrokerExchange(protocol, limits, exchange) != nil {
			t.Fatalf("pre-F8 protocol %d acquired V2 live path", protocol)
		}
	}
	if selectedF8LiveBrokerExchange(8, nil, exchange) != nil ||
		selectedF8LiveBrokerExchange(8, limits, nil) != nil {
		t.Fatal("missing signed P or Host exchange acquired V2 live path")
	}
	selected := selectedF8LiveBrokerExchange(8, limits, exchange)
	if (selected != nil) != (relayF8IssuerQAQualified && relayStockCommonCommunityNativeQualified) {
		t.Fatal("F8 live path did not follow dual QA build gates")
	}
}

func TestF8QAOpaqueLimitsRequireSignedRoomForSeventeenHolders(t *testing.T) {
	selected := relaypolicy.OpaqueFriendLimits{MaxCapabilities: 64, MaxRetainedEvents: 600,
		MaxEventsPerCapability: 16, MaxEnvelopeBytes: 8192, MaxReservedBytes: 5000000,
		MaxLifetime: time.Minute}
	got, err := qualifiedF8QAOpaqueLimits(&selected)
	if relayF8IssuerQAQualified && relayStockCommonCommunityNativeQualified {
		if err != nil || got == nil || got.MaxCapabilitiesPerRequest != 37 ||
			selected.MaxCapabilitiesPerRequest != 0 {
			t.Fatalf("qualified QA bound was not copied from signed ceilings: %+v %v", got, err)
		}
	} else if err == nil || got != nil {
		t.Fatal("ordinary build obtained F8 opaque budget")
	}
	for name, change := range map[string]func(*relaypolicy.OpaqueFriendLimits){
		"slots":    func(v *relaypolicy.OpaqueFriendLimits) { v.MaxCapabilities = 36 },
		"events":   func(v *relaypolicy.OpaqueFriendLimits) { v.MaxRetainedEvents = 591 },
		"per slot": func(v *relaypolicy.OpaqueFriendLimits) { v.MaxEventsPerCapability = 15 },
		"bytes":    func(v *relaypolicy.OpaqueFriendLimits) { v.MaxReservedBytes = 37*16*8192 - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := selected
			change(&wrong)
			if result, err := qualifiedF8QAOpaqueLimits(&wrong); err == nil || result != nil {
				t.Fatal("insufficient signed P opened F8 holder lane")
			}
		})
	}
}
