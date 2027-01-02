package main

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendEventFenceOutcomeHTTPParserHasOneTypeNeutralShape(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	body := `{"op":"observeFriendEventFenceOutcomeV7","requesterId":"` + h("1") +
		`","requestId":"` + h("2") + `","eventDigest":"` + h("3") +
		`","clientNonce":"` + h("4") + `"}`
	parsed, err := readRelayMailboxHTTPRequest(strings.NewReader(body))
	if err != nil || parsed.requesterID != h("1") || parsed.requestID != h("2") ||
		parsed.eventDigest != h("3") || parsed.clientNonce != h("4") {
		t.Fatalf("type-neutral terminal query rejected: %+v %v", parsed, err)
	}
	for _, changed := range []string{
		strings.Replace(body, `"eventDigest"`, `"kind":"withdraw","eventDigest"`, 1),
		strings.Replace(body, `"clientNonce":"`+h("4")+`"`, `"clientNonce":"bad"`, 1),
		strings.Replace(body, `"eventDigest":"`+h("3")+`"`, `"eventDigest":"`+h("3")+`","eventDigest":"`+h("3")+`"`, 1),
	} {
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(changed)); err == nil {
			t.Fatal("variant or malformed terminal query accepted")
		}
	}
}

func TestFriendEventFenceOutcomeHTTPStaysClosedWithoutQualifiedHost(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	called := false
	project := "pawtalk-012345abcdef"
	scope := relayCommunityAuthorityScope{Project: project, ServerID: strings.Repeat("d", 32),
		CutoverDigest: h("e"), RelayID: h("a"), GenerationID: h("b")}
	mailbox := relayDeviceMailbox{gate: &relayAuthorityGate{
		project: project, authority: relayAuthorityDatabase{protocol: 8,
			scope: relaypolicy.FriendCodeScope{RelayID: scope.RelayID, GenerationID: scope.GenerationID}}},
		friendRequests: &relayFriendRequestPolicy{}, friendDecisionV7Qualified: true,
		friendDecisionHostScope: scope, friendDecisionHostKey: make(ed25519.PublicKey, ed25519.PublicKeySize),
		friendDecisionHostObserve: func(context.Context, relayHostAuthorityHead,
			string, string, string, string) (relayFriendDecisionHostAttestation, error) {
			called = true
			return relayFriendDecisionHostAttestation{}, nil
		},
		friendEventFenceHostExchange: func(context.Context, []byte) ([]byte, error) {
			called = true
			return nil, nil
		}}
	if !mailbox.friendDecisionHostObservationEnabled() || mailbox.friendEventFenceOutcomeHTTPEnabled() {
		t.Fatal("separate terminal-result qualifier was bypassed")
	}
	var binding [32]byte
	binding[0] = 1
	err := mailbox.observeFriendEventFenceOutcomeHTTP(t.Context(), binding, "credential",
		h("1"), h("2"), h("3"), h("4"), func(context.Context, friendEventFenceOutcome) error {
			called = true
			return nil
		})
	if err == nil || called {
		t.Fatal("unqualified terminal result reached Host or HTTP response")
	}
}
