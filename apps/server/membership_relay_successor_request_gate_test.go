package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestF6AddressedFriendRequestCannotFallBackToLegacyNoCommitment(t *testing.T) {
	mailbox := relayDeviceMailbox{
		gate:           &relayAuthorityGate{authority: relayAuthorityDatabase{protocol: 6}},
		broker:         &embeddedRelayBroker{},
		friendRequests: &relayFriendRequestPolicy{maxTTL: time.Hour},
		signalPreKeys:  &relaySignalPreKeyPolicy{},
	}
	input := relayFriendRequestSubmission{RecipientID: strings.Repeat("a", 64),
		RecipientDeviceID: strings.Repeat("b", 64), RequestID: strings.Repeat("c", 64)}
	var binding [32]byte
	binding[0] = 1
	if _, err := mailbox.submitFriendRequest(t.Context(), binding, "", input); !errors.Is(err, errRelaySessionDenied) {
		t.Fatalf("F6 accepted uncommitted legacy request: %v", err)
	}
}
