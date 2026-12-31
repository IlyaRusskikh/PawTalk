//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayV2BrokerVerifyRequiresExactPhysicalState(t *testing.T) {
	policy := testWindowsRelayV2BudgetPolicy()
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
		RuntimeID: strings.Repeat("c", 32)}
	head := windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("d", 64),
		Digest: strings.Repeat("e", 64)}
	split, err := windowsRelayV2BudgetSplitDigest(binding.RelayID, binding.Generation, policy)
	if err != nil {
		t.Fatal(err)
	}
	physical, err := windowsRelayV2PhysicalConfigDigest(split, "1024")
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{1, 2, 3}
	raw, err := makeWindowsRelayV2BrokerVerifyRequest(binding, head, strings.Repeat("f", 64),
		policy, "1024", physical, key)
	if err != nil {
		t.Fatal(err)
	}
	var sent windowsRelayV2BrokerVerifyFrame
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	ready := true
	reply := windowsRelayV2BrokerVerifyFrame{Version: 1, Binding: binding, Head: head,
		Nonce: sent.Nonce, PolicyDigest: split, MaxEnvelopeBytes: "1024",
		PhysicalDigest: physical, ManifestDigest: strings.Repeat("1", 64), BrokerReady: &ready}
	macFrame := reply
	macFrame.ExpectedPhysicalDigest = physical
	proof, err := windowsRelayHostFrameMAC(key, "pawtalk-relay-v2-broker-verify-response-v1",
		windowsRelayV2BrokerVerifyFields(macFrame, true))
	if err != nil {
		t.Fatal(err)
	}
	reply.MAC = hex.EncodeToString(proof)
	response, _ := json.Marshal(reply)
	response = append(response, '\n')
	if got, err := verifyWindowsRelayV2BrokerVerifyResponse(raw, response, key); err != nil ||
		got != reply.ManifestDigest {
		t.Fatalf("read-only broker receipt rejected: %q, %v", got, err)
	}
	reply.PhysicalDigest = strings.Repeat("2", 64)
	changed, _ := json.Marshal(reply)
	if _, err := verifyWindowsRelayV2BrokerVerifyResponse(raw, append(changed, '\n'), key); err == nil {
		t.Fatal("accepted different physical config")
	}
	reply.PhysicalDigest = physical
	reply.BrokerReady = new(bool)
	changed, _ = json.Marshal(reply)
	if _, err := verifyWindowsRelayV2BrokerVerifyResponse(raw, append(changed, '\n'), key); err == nil {
		t.Fatal("accepted brokerReady=false")
	}
	if _, err := makeWindowsRelayV2BrokerVerifyRequest(binding, head, strings.Repeat("f", 64),
		policy, "1024", strings.Repeat("0", 64), key); err == nil {
		t.Fatal("accepted operator-substituted expected physical digest")
	}
}

func TestWindowsRelayV2BrokerVerifyCrossPlatformMACVector(t *testing.T) {
	key := [32]byte{9}
	frame := windowsRelayV2BrokerVerifyFrame{Version: 1,
		Binding: windowsRelayWorkerBinding{Project: "pawtalk-000000000001",
			RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
			RuntimeID: strings.Repeat("c", 32)},
		Head: windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64),
			Digest: strings.Repeat("2", 64)},
		Nonce:                  strings.Repeat("1", 64),
		PolicyDigest:           "4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38",
		MaxEnvelopeBytes:       "1024",
		ExpectedPhysicalDigest: "f02886b834219712638e457bbaad3abf82460a0592336939e962097fd4dedb52"}
	request, err := windowsRelayHostFrameMAC(key, "pawtalk-relay-v2-broker-verify-request-v1",
		windowsRelayV2BrokerVerifyFields(frame, false))
	if err != nil || hex.EncodeToString(request) != "d78fe2d5c2a9882c4de394d86974ce160a364316f1424bc4ff23f6b2dfb92423" {
		t.Fatalf("Server request MAC differs: %x %v", request, err)
	}
	frame.ManifestDigest = strings.Repeat("3", 64)
	response, err := windowsRelayHostFrameMAC(key, "pawtalk-relay-v2-broker-verify-response-v1",
		windowsRelayV2BrokerVerifyFields(frame, true))
	if err != nil || hex.EncodeToString(response) != "572586ce3510577e8ed802eaf2257ae4e34a63c8345542a9f83addf70bb9272b" {
		t.Fatalf("Server response MAC differs: %x %v", response, err)
	}
}
