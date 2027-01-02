package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionV7MutationRequiresSeparateQualifiedRoute(t *testing.T) {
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
			return relayFriendDecisionHostAttestation{}, nil
		}}
	if mailbox.friendDecisionMutationAllowed() {
		t.Fatal("read-only F7 Host observation opened decision mutation")
	}
	mailbox.friendDecisionV7Qualified = true
	if !mailbox.friendDecisionMutationAllowed() {
		t.Fatal("qualified F7 route did not allow decision mutation")
	}
	mailbox.friendDecisionHostKey = nil
	if mailbox.friendDecisionMutationAllowed() {
		t.Fatal("missing signed Host issuer allowed F7 mutation")
	}
	mailbox.friendDecisionHostKey = make(ed25519.PublicKey, ed25519.PublicKeySize)
	mailbox.friendDecisionHostScope.GenerationID = strings.Repeat("e", 64)
	if mailbox.friendDecisionMutationAllowed() {
		t.Fatal("foreign Host generation allowed F7 mutation")
	}
}

func TestFriendDecisionV7TransferHTTPRequiresBothExactProofs(t *testing.T) {
	base := `{"op":"beginFriendDecisionTransferV7","requesterId":"` + strings.Repeat("a", 64) +
		`","requestId":"` + strings.Repeat("b", 64) + `","decisionGenesis":{},"decisionTransfer":{}}`
	request, err := readRelayMailboxHTTPRequest(strings.NewReader(base))
	if err != nil || request.op != "beginFriendDecisionTransferV7" {
		t.Fatalf("exact v7 body rejected: %v", err)
	}
	for _, body := range []string{
		strings.Replace(base, `,"decisionGenesis":{}`, "", 1),
		strings.Replace(base, `,"decisionTransfer":{}`, "", 1),
		strings.Replace(base, `"decisionGenesis":{}`, `"decisionGenesis":null`, 1),
		strings.Replace(base, `"decisionTransfer":{}`, `"decisionTransfer":null`, 1),
		strings.Replace(base, `"decisionGenesis":{}`, `"decisionGenesis":{},"decisionGenesis":{}`, 1),
		strings.Replace(base, `"decisionTransfer":{}`, `"decisionTransfer":{},"decisionAck":{}`, 1),
	} {
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(body)); err == nil {
			t.Fatalf("invalid v7 body accepted: %s", body)
		}
	}
}

func TestFriendDecisionV7TransferFollowupHTTPProofShape(t *testing.T) {
	ident := strings.Repeat("a", 64)
	for _, operation := range []struct {
		name, suffix string
	}{
		{"ackFriendDecisionTransferV7", `,"decisionAck":{}`},
		{"confirmFriendDecisionTransferV7", `,"decisionAck":{},"decisionConfirmation":{}`},
	} {
		body := `{"op":"` + operation.name + `","requesterId":"` + ident +
			`","requestId":"` + ident + `","decisionGenesis":{},"decisionTransfer":{}` +
			operation.suffix + `}`
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(body)); err != nil {
			t.Fatalf("%s exact signed shape: %v", operation.name, err)
		}
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(strings.Replace(body,
			`"decisionGenesis":{},`, "", 1))); err == nil {
			t.Fatalf("%s accepted missing genesis", operation.name)
		}
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(strings.Replace(body,
			`"decisionAck":{}`, `"decisionAck":null`, 1))); err == nil {
			t.Fatalf("%s accepted null ACK", operation.name)
		}
	}
}

func TestFriendDecisionV7SuccessorHTTPProofShape(t *testing.T) {
	ident := strings.Repeat("a", 64)
	for _, operation := range []struct {
		name, suffix string
	}{
		{"claimFriendDecisionSuccessorPreKeyV7", ""},
		{"issueFriendDecisionSuccessorControlV7", `,"opaqueBearer":"bearer","expiresAtMs":1800000000000`},
	} {
		body := `{"op":"` + operation.name + `","requesterId":"` + ident +
			`","requestId":"` + ident + `","decisionGenesis":{},"decisionTransfer":{},"decisionAck":{}` +
			operation.suffix + `}`
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(body)); err != nil {
			t.Fatalf("%s exact signed shape: %v", operation.name, err)
		}
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(strings.Replace(body,
			`"decisionGenesis":{},`, "", 1))); err == nil {
			t.Fatalf("%s accepted missing genesis", operation.name)
		}
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(strings.Replace(body,
			`"decisionAck":{}`, `"decisionAck":null`, 1))); err == nil {
			t.Fatalf("%s accepted null ACK", operation.name)
		}
	}
}

func TestFriendDecisionV7HolderCapabilitiesHTTPRequiresExactTypeNeutralFields(t *testing.T) {
	ident := strings.Repeat("a", 64)
	bearer := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	body := `{"op":"issueFriendDecisionV7HolderCapabilities","requesterId":"` + ident +
		`","requestId":"` + ident + `","digest":"` + ident +
		`","decisionGenesis":{},"holderCapabilities":[{"recipientDeviceId":"` + ident +
		`","opaqueBearer":"` + bearer + `","clientNonce":"` + ident +
		`"}],"expiresAtMs":1800000000000}`
	if request, err := readRelayMailboxHTTPRequest(strings.NewReader(body)); err != nil ||
		request.op != "issueFriendDecisionV7HolderCapabilities" {
		t.Fatalf("exact type-neutral holder request rejected: %v", err)
	}
	for _, invalid := range []string{
		strings.Replace(body, `,"decisionGenesis":{}`, "", 1),
		strings.Replace(body, `"decisionGenesis":{}`, `"decisionGenesis":null`, 1),
		strings.Replace(body, `"clientNonce":"`+ident+`"`, `"clientNonce":null`, 1),
		strings.Replace(body, `"recipientDeviceId":"`+ident+`"`, `"recipientDeviceId":null`, 1),
		strings.Replace(body, `,"digest":"`+ident+`"`, "", 1),
		strings.Replace(body, `"op":"issueFriendDecisionV7HolderCapabilities"`,
			`"op":"issueFriendDecisionV7HolderCapabilities","kind":"withdraw"`, 1),
	} {
		if _, err := readRelayMailboxHTTPRequest(strings.NewReader(invalid)); err == nil {
			t.Fatalf("invalid holder request accepted: %s", invalid)
		}
	}
}
