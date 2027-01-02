package main

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestFriendEventFenceCompleteGateRejectsUnpinnedOrEarlierProtocol(t *testing.T) {
	called := false
	exchange := func(context.Context, []byte) ([]byte, error) {
		called = true
		return nil, nil
	}
	mailbox := relayDeviceMailbox{gate: &relayAuthorityGate{
		authority: relayAuthorityDatabase{protocol: 7}},
		friendRequests: &relayFriendRequestPolicy{}, friendDecisionV7Qualified: true,
		friendDecisionHostKey: ed25519.PublicKey(strings.Repeat("q", 32))}
	requester, request, event := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	if _, _, err := mailbox.observeFriendEventFenceCompleteOutcome(t.Context(), requester, request, event,
		nil, exchange); err == nil || called {
		t.Fatal("earlier protocol reached F7 Host outcome exchange")
	}
	mailbox.gate.authority.protocol = 8
	mailbox.friendDecisionV7Qualified = false
	if _, _, err := mailbox.observeFriendEventFenceCompleteOutcome(t.Context(), requester, request, event,
		nil, exchange); err == nil || called {
		t.Fatal("unqualified protocol 8 reached F7 Host outcome exchange")
	}
	mailbox.friendDecisionV7Qualified = true
	mailbox.friendDecisionHostKey = nil
	if _, _, err := mailbox.observeFriendEventFenceCompleteOutcome(t.Context(), requester, request, event,
		nil, exchange); err == nil || called {
		t.Fatal("missing pinned Host signer reached F7 exchange")
	}
}
