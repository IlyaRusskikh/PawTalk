package main

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestRelayV2BrokerStatusCrossLanguageVectorAndTampering(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	head := relayHostAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)}
	begin := relayV2BrokerStatusBeginRequest{Version: 1, Binding: binding, Head: head,
		Nonce: strings.Repeat("0", 64), IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	beginMAC, err := begin.mac(key)
	if err != nil || hex.EncodeToString(beginMAC) != "47a2f652c6685d1a874637dd4ba1f6eaf5952bee37e1b06636c1ba90c456c796" {
		t.Fatalf("begin request vector: %x, %v", beginMAC, err)
	}
	challenge := relayV2BrokerStatusBeginResponse{Version: 1, Nonce: begin.Nonce,
		Challenge: strings.Repeat("2", 64), ExpiresAtMS: 1800000004000,
		MAC: "b14ff6edad77b6de0d1f56500a0136194b01ee2f264f82ba1145b4368301468f"}
	if !challenge.verify(key, begin) {
		t.Fatal("begin response vector rejected")
	}
	altered := challenge
	altered.ExpiresAtMS++
	if altered.verify(key, begin) {
		t.Fatal("altered challenge deadline accepted")
	}
	finish := relayV2BrokerStatusFinishRequest{Version: 1, Binding: binding, Head: head,
		Nonce: begin.Nonce, Challenge: challenge.Challenge, IssuedAtMS: begin.IssuedAtMS,
		ExpiresAtMS: challenge.ExpiresAtMS, PhysicalDigest: strings.Repeat("3", 64), BrokerReady: true}
	finishMAC, err := finish.mac(key)
	if err != nil || hex.EncodeToString(finishMAC) != "6ca985f50538b09e779ba84a73f888246a2e01defe4bb492dd572eda4086e650" {
		t.Fatalf("finish request vector: %x, %v", finishMAC, err)
	}
	ready := relayV2BrokerStatusFinishResponse{Version: 1, Nonce: finish.Nonce,
		Challenge: finish.Challenge, PhysicalDigest: finish.PhysicalDigest, BrokerReady: true,
		MAC: "e4649a2bdff17d6728bc1fc1902b6ec4f12668d98721f5a759b6997825a8d5a8"}
	if !ready.verify(key, finish) {
		t.Fatal("finish response vector rejected")
	}
	finish.BrokerReady = false
	if _, err := finish.mac(key); err == nil {
		t.Fatal("unready finish signed")
	}
	finish.BrokerReady = true
	finish.Head.Digest = strings.Repeat("4", 64)
	if ready.verify(key, finish) {
		t.Fatal("different authority head accepted")
	}
}
