package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFriendDecisionV7LeaseHostMACCrossLanguageAndTamper(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	device := sha256.Sum256(bytesRepeated(0x72, 32))
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	request := relayFriendDecisionV7LeaseHostRequest{Version: 1,
		Binding: relayHostBinding{Project: scope.Project, RelayID: scope.RelayID,
			Generation: scope.GenerationID, RuntimeID: strings.Repeat("a", 32)},
		Scope: scope, Head: relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)},
		RequesterID: strings.Repeat("a", 64), RequestID: strings.Repeat("b", 64),
		FriendRequestDigest: strings.Repeat("c", 64), GenesisBytes: "e30",
		HolderDeviceID: hex.EncodeToString(device[:]), CapabilityDigest: strings.Repeat("2", 64),
		ClientNonce: strings.Repeat("3", 64), Nonce: strings.Repeat("c", 64),
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	mac, err := request.mac(secret, "")
	if err != nil || hex.EncodeToString(mac) != "708bfc792904356b61aafc5d467229f2c7f3688563ec6e907357972b82aa0643" {
		t.Fatalf("Go/Linux Host MAC mismatch: %x %v", mac, err)
	}
	for _, mutation := range []func(*relayFriendDecisionV7LeaseHostRequest){
		func(r *relayFriendDecisionV7LeaseHostRequest) { r.GenesisBytes = "eyB9" },
		func(r *relayFriendDecisionV7LeaseHostRequest) { r.HolderDeviceID = strings.Repeat("f", 64) },
		func(r *relayFriendDecisionV7LeaseHostRequest) { r.CapabilityDigest = strings.Repeat("f", 64) },
		func(r *relayFriendDecisionV7LeaseHostRequest) { r.ExpiresAtMS-- },
	} {
		changed := request
		mutation(&changed)
		other, err := changed.mac(secret, "")
		if err == nil && hex.EncodeToString(other) == hex.EncodeToString(mac) {
			t.Fatal("altered lease request retained MAC")
		}
	}
}

func TestFriendDecisionV7LeaseHostQueryRequiresExactSignedResponse(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	issuer := ed25519.NewKeyFromSeed(bytesRepeated(0x71, 32))
	public := issuer.Public().(ed25519.PublicKey)
	device := bytesRepeated(0x72, 32)
	deviceDigest := sha256.Sum256(device)
	signal := make([]byte, 33)
	signal[0] = 5
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	binding := relayHostBinding{Project: scope.Project, RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("a", 32)}
	head := relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)}
	issued := time.UnixMilli(1800000000000)
	requester, requestID, requestDigest := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	holderID := hex.EncodeToString(deviceDigest[:])
	respond := func(tamper bool) exchangeCommunityDisclosureHost {
		return func(_ context.Context, wire []byte) ([]byte, error) {
			var envelope struct {
				Operation string                                `json:"operation"`
				Request   relayFriendDecisionV7LeaseHostRequest `json:"request"`
			}
			if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != "friend-decision-holder-lease-v7" {
				t.Fatal("wrong Host operation")
			}
			request := envelope.Request
			requestMAC, err := request.mac(secret, "")
			if err != nil || request.MAC != hex.EncodeToString(requestMAC) {
				t.Fatal("wrong Host request MAC")
			}
			lineage := relayFriendDecisionHostLineage{PredecessorHead: relayHostAuthorityHead{Revision: 6,
				Operation: strings.Repeat("7", 64), Digest: strings.Repeat("8", 64)},
				TransitionHead: head, ApprovalDigest: strings.Repeat("9", 64)}
			lease := relayFriendDecisionV7HolderLease{Schema: 1, Scope: scope, Head: head, Lineage: lineage,
				Decision: friendDecisionVerifyHead{RequesterID: requester, RequestID: requestID,
					FriendRequestDigest: requestDigest, RecipientID: strings.Repeat("d", 64),
					CurrentDeviceID: holderID, Epoch: 1, HeadDigest: strings.Repeat("e", 64), Phase: "ACTIVE"},
				Holder: relayFriendDecisionV7LeaseHolder{DeviceID: holderID,
					DeviceKey: base64.RawURLEncoding.EncodeToString(device), RosterHead: strings.Repeat("f", 64),
					SignalPublicKey: base64.RawURLEncoding.EncodeToString(signal), GrantCommitment: strings.Repeat("1", 64)},
				Budget: relayFriendDecisionV7LeaseBudget{AudienceCount: 1, MaxCapabilitiesPerRequest: 5,
					MaxEventsPerCapability: 16, MaxEnvelopeBytes: 3072, MaxReservedBytes: 1048576, MaxCapabilityLifetimeMS: 900000},
				CapabilityDigest: request.CapabilityDigest, ClientNonce: request.ClientNonce,
				IssuedAtMS: issued.UnixMilli(), ExpiresAtMS: issued.Add(30 * time.Second).UnixMilli(), IssuerKeyID: publicKeyID(public)}
			frame, err := lease.frame()
			if err != nil {
				t.Fatal(err)
			}
			lease.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer, frame))
			if tamper {
				lease.Holder.DeviceID = strings.Repeat("f", 64)
			}
			responseMAC, err := request.mac(secret, lease.Signature)
			if err != nil {
				t.Fatal(err)
			}
			return json.Marshal(relayFriendDecisionV7LeaseHostResponse{Version: 1, Nonce: request.Nonce,
				Lease: lease, MAC: hex.EncodeToString(responseMAC)})
		}
	}
	call := func(exchange exchangeCommunityDisclosureHost) (relayFriendDecisionV7HolderLease, error) {
		return queryFriendDecisionV7HolderLeaseHost(t.Context(), binding, scope, head,
			requester, requestID, requestDigest, json.RawMessage(`{}`), holderID,
			base64.RawURLEncoding.EncodeToString(bytesRepeated(0x73, 32)), strings.Repeat("3", 64),
			secret, public, func() time.Time { return issued }, exchange)
	}
	if got, err := call(respond(false)); err != nil || got.Holder.DeviceID != holderID {
		t.Fatalf("exact lease rejected: %+v %v", got, err)
	}
	if _, err := call(respond(true)); err == nil {
		t.Fatal("tampered holder accepted")
	}
}
