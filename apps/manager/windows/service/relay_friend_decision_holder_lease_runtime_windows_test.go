//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsFriendDecisionHolderLeaseHostRequestMAC(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	device := sha256.Sum256([]byte(strings.Repeat("r", 32)))
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	binding := windowsRelayWorkerBinding{Project: scope.Project, RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("a", 32)}
	request := windowsFriendDecisionHolderLeaseRequest{Version: 1, Binding: binding, Scope: scope,
		Head:        windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)},
		RequesterID: strings.Repeat("a", 64), RequestID: strings.Repeat("b", 64),
		FriendRequestDigest: strings.Repeat("c", 64), GenesisBytes: "e30",
		HolderDeviceID: hex.EncodeToString(device[:]), CapabilityDigest: strings.Repeat("2", 64),
		ClientNonce: strings.Repeat("3", 64), Nonce: strings.Repeat("c", 64),
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	mac, err := windowsRelayHostFrameMAC(secret, windowsFriendDecisionHolderLeaseRequestDomain, request.fields())
	if err != nil || hex.EncodeToString(mac) != "708bfc792904356b61aafc5d467229f2c7f3688563ec6e907357972b82aa0643" {
		t.Fatalf("Windows/Go/Linux Host MAC mismatch: %x %v", mac, err)
	}
	request.MAC = hex.EncodeToString(mac)
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseWindowsFriendDecisionHolderLeaseRequest(raw, binding, secret, request.IssuedAtMS)
	if err != nil || parsed != request {
		t.Fatalf("exact F7 Host request rejected: %v", err)
	}
	changed := request
	changed.CapabilityDigest = strings.Repeat("f", 64)
	changedRaw, _ := json.Marshal(changed)
	if _, err = parseWindowsFriendDecisionHolderLeaseRequest(changedRaw, binding, secret, request.IssuedAtMS); err == nil {
		t.Fatal("altered capability retained Host request authority")
	}
	duplicate := strings.Replace(string(raw), `"nonce":"`+request.Nonce+`"`,
		`"nonce":"`+request.Nonce+`","nonce":"`+request.Nonce+`"`, 1)
	if _, err = parseWindowsFriendDecisionHolderLeaseRequest([]byte(duplicate), binding, secret, request.IssuedAtMS); err == nil {
		t.Fatal("duplicate Host nonce accepted")
	}
}
