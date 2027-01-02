package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionHostObservationV7AdvertisesOnlyQualifiedIssuer(t *testing.T) {
	project := "pawtalk-012345abcdef"
	relayID, generationID := strings.Repeat("a", 64), strings.Repeat("b", 64)
	scope := relayCommunityAuthorityScope{Project: project, ServerID: strings.Repeat("c", 32),
		CutoverDigest: strings.Repeat("d", 64), RelayID: relayID, GenerationID: generationID}
	gate := &relayAuthorityGate{project: project, authority: relayAuthorityDatabase{
		protocol: 7, scope: relaypolicy.FriendCodeScope{RelayID: relayID, GenerationID: generationID}}}
	mailbox := relayDeviceMailbox{gate: gate, friendRequests: &relayFriendRequestPolicy{},
		friendDecisionHostScope: scope, friendDecisionHostKey: make(ed25519.PublicKey, ed25519.PublicKeySize),
		friendDecisionHostObserve: func(context.Context, relayHostAuthorityHead, string, string, string, string) (
			relayFriendDecisionHostAttestation, error) {
			return relayFriendDecisionHostAttestation{}, errors.New("Host unavailable")
		}}
	for _, protocol := range []int{5, 6, 7} {
		gate.authority.protocol = protocol
		if !mailbox.friendDecisionHostObservationEnabled() {
			t.Fatalf("qualified protocol %d did not advertise observation", protocol)
		}
	}
	for _, protocol := range []int{0, 4, 8} {
		gate.authority.protocol = protocol
		if mailbox.friendDecisionHostObservationEnabled() {
			t.Fatalf("unsupported protocol %d advertised observation", protocol)
		}
	}
	gate.authority.protocol = 8
	mailbox.friendDecisionV7Qualified = true
	if !mailbox.friendDecisionHostObservationEnabled() {
		t.Fatal("qualified protocol 8 did not advertise exact Host observation")
	}
	mailbox.friendDecisionV7Qualified = false
	gate.authority.protocol = 7
	mailbox.friendDecisionHostScope.GenerationID = strings.Repeat("e", 64)
	if mailbox.friendDecisionHostObservationEnabled() {
		t.Fatal("foreign generation advertised observation")
	}
	mailbox.friendDecisionHostScope = scope
	mailbox.friendDecisionHostKey = nil
	if mailbox.friendDecisionHostObservationEnabled() {
		t.Fatal("missing Host key advertised observation")
	}
	mailbox.friendDecisionHostKey = make(ed25519.PublicKey, ed25519.PublicKeySize)
	mailbox.friendDecisionHostObserve = nil
	if mailbox.friendDecisionHostObservationEnabled() {
		t.Fatal("missing Host exchange advertised observation")
	}
}
