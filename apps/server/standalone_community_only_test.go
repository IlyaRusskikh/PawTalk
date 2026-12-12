package main

import (
	"context"
	"errors"
	"testing"
)

func TestCommunityOnlyBridgeRejectsRelayAuthority(t *testing.T) {
	owner := func(context.Context, *membershipStore, string) (*relayMailboxHTTPHandler, func(), error) {
		t.Fatal("Relay owner must not be called by Community-only bridge")
		return nil, nil, nil
	}
	if err := standaloneWithRelayOwner([]string{standaloneCommunityOnlyCommand}, owner); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("inherited Relay owner: %v", err)
	}
	if err := standaloneWithRelayOwner([]string{standaloneCommunityOnlyCommand, "healthcheck"}, nil); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("extra command: %v", err)
	}
	for _, name := range []string{relayStartupBindingEnv, relayStartupGenesisEnv, "PAWTALK_RELAY_CHECKPOINT_STATE_BINDING", "PAWTALK_RELAY_FUTURE_AUTHORITY", "PAWTALK_TEST_RELAY_BYPASS"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "")
			if err := standaloneWithRelayOwner([]string{standaloneCommunityOnlyCommand}, nil); !errors.Is(err, errRelayHostObservationDenied) {
				t.Fatalf("inherited %s: %v", name, err)
			}
		})
	}
}
