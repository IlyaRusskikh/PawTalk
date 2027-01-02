package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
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
