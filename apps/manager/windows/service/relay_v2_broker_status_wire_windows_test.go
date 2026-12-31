//go:build windows

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWindowsRelayV2BrokerStatusRequiresOneUseChallengeAndPhysicalDigest(t *testing.T) {
	secret := [32]byte{1, 2, 3}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
		RuntimeID: strings.Repeat("c", 32)}
	head := windowsRelayAuthorityHead{Revision: 10, Operation: strings.Repeat("d", 64),
		Digest: strings.Repeat("e", 64)}
	begin := windowsRelayV2BrokerStatusBegin{Version: 1, Binding: binding, Head: head,
		Nonce: strings.Repeat("f", 64), IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	proof, err := windowsRelayHostFrameMAC(secret, windowsRelayV2BrokerStatusBeginRequestDomain,
		begin.fields())
	if err != nil {
		t.Fatal(err)
	}
	begin.MAC = hex.EncodeToString(proof)
	raw, _ := json.Marshal(windowsRelayV2BrokerStatusBeginEnvelope{
		Operation: "relay-v2-broker-status-begin-v1", Request: begin})
	if _, err := decodeWindowsRelayV2BrokerStatusBegin(raw, binding, secret, begin.IssuedAtMS); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeWindowsRelayV2BrokerStatusBegin(bytes.Replace(raw,
		[]byte(begin.Nonce), []byte(strings.Repeat("0", 64)), 1), binding, secret,
		begin.IssuedAtMS); err == nil {
		t.Fatal("accepted changed Server nonce")
	}
	challenge := strings.Repeat("1", 64)
	if _, err := makeWindowsRelayV2BrokerStatusBeginReceipt(begin, challenge,
		begin.ExpiresAtMS, secret); err != nil {
		t.Fatal(err)
	}
	finish := windowsRelayV2BrokerStatusFinish{Version: 1, Binding: binding, Head: head,
		Nonce: begin.Nonce, Challenge: challenge, IssuedAtMS: begin.IssuedAtMS,
		ExpiresAtMS: begin.ExpiresAtMS, PhysicalDigest: strings.Repeat("2", 64),
		BrokerReady: true}
	proof, err = windowsRelayHostFrameMAC(secret, windowsRelayV2BrokerStatusFinishRequestDomain,
		finish.fields())
	if err != nil {
		t.Fatal(err)
	}
	finish.MAC = hex.EncodeToString(proof)
	finished, _ := json.Marshal(windowsRelayV2BrokerStatusFinishEnvelope{
		Operation: "relay-v2-broker-status-finish-v1", Request: finish})
	if _, err := decodeWindowsRelayV2BrokerStatusFinish(finished, binding, secret, begin.IssuedAtMS); err != nil {
		t.Fatal(err)
	}
	if _, err := makeWindowsRelayV2BrokerStatusFinishReceipt(finish, secret); err != nil {
		t.Fatal(err)
	}
	finish.BrokerReady = false
	falseFrame, _ := json.Marshal(windowsRelayV2BrokerStatusFinishEnvelope{
		Operation: "relay-v2-broker-status-finish-v1", Request: finish})
	if _, err := decodeWindowsRelayV2BrokerStatusFinish(falseFrame, binding, secret, begin.IssuedAtMS); err == nil {
		t.Fatal("accepted brokerReady=false")
	}
	active := &windowsRelayPinnedCommunitySession{brokerReady: &windowsRelayV2BrokerStatusReady{
		binding: binding, head: head, physicalDigest: strings.Repeat("2", 64),
		expires: time.Now().Add(time.Second).UnixMilli()}}
	if !active.consumeWindowsRelayV2BrokerStatus(binding, head, strings.Repeat("2", 64)) ||
		active.consumeWindowsRelayV2BrokerStatus(binding, head, strings.Repeat("2", 64)) {
		t.Fatal("live broker status was not consumed exactly once")
	}
}

func TestWindowsRelayV2BrokerStatusCrossPlatformMACVectors(t *testing.T) {
	var key [32]byte
	for index := range key {
		key[index] = byte(index + 1)
	}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	head := windowsRelayAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64),
		Digest: strings.Repeat("1", 64)}
	begin := windowsRelayV2BrokerStatusBegin{Version: 1, Binding: binding, Head: head,
		Nonce: strings.Repeat("0", 64), IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	proof, err := windowsRelayHostFrameMAC(key, windowsRelayV2BrokerStatusBeginRequestDomain, begin.fields())
	if err != nil || hex.EncodeToString(proof) != "47a2f652c6685d1a874637dd4ba1f6eaf5952bee37e1b06636c1ba90c456c796" {
		t.Fatalf("begin request MAC differs: %x, %v", proof, err)
	}
	beginResponse, err := makeWindowsRelayV2BrokerStatusBeginReceipt(begin, strings.Repeat("2", 64),
		1800000004000, key)
	var beginReceipt windowsRelayV2BrokerStatusBeginReceipt
	if err != nil || json.Unmarshal(beginResponse, &beginReceipt) != nil ||
		beginReceipt.MAC != "b14ff6edad77b6de0d1f56500a0136194b01ee2f264f82ba1145b4368301468f" {
		t.Fatalf("begin response MAC differs: %q, %v", beginReceipt.MAC, err)
	}
	finish := windowsRelayV2BrokerStatusFinish{Version: 1, Binding: binding, Head: head,
		Nonce: begin.Nonce, Challenge: strings.Repeat("2", 64),
		IssuedAtMS: begin.IssuedAtMS, ExpiresAtMS: 1800000004000,
		PhysicalDigest: strings.Repeat("3", 64), BrokerReady: true}
	proof, err = windowsRelayHostFrameMAC(key, windowsRelayV2BrokerStatusFinishRequestDomain,
		finish.fields())
	if err != nil || hex.EncodeToString(proof) != "6ca985f50538b09e779ba84a73f888246a2e01defe4bb492dd572eda4086e650" {
		t.Fatalf("finish request MAC differs: %x, %v", proof, err)
	}
	finishResponse, err := makeWindowsRelayV2BrokerStatusFinishReceipt(finish, key)
	var finishReceipt windowsRelayV2BrokerStatusFinishReceipt
	if err != nil || json.Unmarshal(finishResponse, &finishReceipt) != nil ||
		finishReceipt.MAC != "e4649a2bdff17d6728bc1fc1902b6ec4f12668d98721f5a759b6997825a8d5a8" {
		t.Fatalf("finish response MAC differs: %q, %v", finishReceipt.MAC, err)
	}
}
