package main

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestRelayV2BrokerVerifyWorkerCrossLanguageMACVector(t *testing.T) {
	var key [32]byte
	key[0] = 9
	request := relayV2BrokerVerifyFrame{Version: 1,
		Binding: relayHostBinding{Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		Head:  relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("2", 64)},
		Nonce: strings.Repeat("1", 64), PolicyDigest: "4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38",
		MaxEnvelopeBytes: "1024", ExpectedPhysicalDigest: "f02886b834219712638e457bbaad3abf82460a0592336939e962097fd4dedb52"}
	mac, err := relayHostMAC(key, append([]string{relayV2BrokerVerifyRequestDomain}, request.fields()...)...)
	if err != nil || hex.EncodeToString(mac) != "d78fe2d5c2a9882c4de394d86974ce160a364316f1424bc4ff23f6b2dfb92423" {
		t.Fatalf("verify request vector: %x %v", mac, err)
	}
	mac, err = relayHostMAC(key, append([]string{relayV2BrokerVerifyResponseDomain},
		append(request.fields(), strings.Repeat("3", 64), "1")...)...)
	if err != nil || hex.EncodeToString(mac) != "572586ce3510577e8ed802eaf2257ae4e34a63c8345542a9f83addf70bb9272b" {
		t.Fatalf("verify response vector: %x %v", mac, err)
	}
}

func TestF7LeaseMarkerBrokerVerifyDistinctCrossLanguageMACVector(t *testing.T) {
	var key [32]byte
	key[0] = 9
	request := relayV2BrokerVerifyFrame{Version: 1,
		Binding: relayHostBinding{Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		Head:  relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("2", 64)},
		Nonce: strings.Repeat("1", 64), PolicyDigest: "4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38",
		MaxEnvelopeBytes: "1024", ExpectedPhysicalDigest: "f02886b834219712638e457bbaad3abf82460a0592336939e962097fd4dedb52"}
	mac, err := relayHostMAC(key, append([]string{relayF7LeaseMarkerBrokerVerifyRequestDomain}, request.fields()...)...)
	if err != nil || hex.EncodeToString(mac) != "3b32422246a68de3d4bb79010bff70aeec786d5b785ab66d869b2ef5ddc550ee" {
		t.Fatalf("F8 broker request vector: %x %v", mac, err)
	}
	mac, err = relayHostMAC(key, append([]string{relayF7LeaseMarkerBrokerVerifyResponseDomain},
		append(request.fields(), strings.Repeat("3", 64), "1")...)...)
	if err != nil || hex.EncodeToString(mac) != "373542e81dadc9a9006afcfaee92a2c0fe0a901fbec18a795013a70371a2f7ec" {
		t.Fatalf("F8 broker response vector: %x %v", mac, err)
	}
}
