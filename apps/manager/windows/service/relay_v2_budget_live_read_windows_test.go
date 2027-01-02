//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayV2BudgetLiveReadExactRequest(t *testing.T) {
	var key [32]byte
	key[0] = 1
	binding := windowsRelayWorkerBinding{Project: "pawtalk-000000000001",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
		RuntimeID: strings.Repeat("c", 32)}
	head := windowsRelayAuthorityHead{Revision: 8, Operation: strings.Repeat("d", 64),
		Digest: strings.Repeat("e", 64)}
	request := windowsRelayV2BrokerStatusBegin{Version: 1, Binding: binding, Head: head,
		Nonce: strings.Repeat("f", 64), IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	mac, err := windowsRelayHostFrameMAC(key, windowsRelayV2BudgetLiveReadRequestDomain,
		request.fields())
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(mac) != "8152c264e70a461ac4964e89de3005772f6049f28bf56bcb26ab45aa4efde619" {
		t.Fatal("Linux/Windows F8 live-read MAC frame changed")
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(windowsRelayV2BudgetLiveReadEnvelope{
		Operation: "relay-v2-budget-live-read-v8", Request: request})
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := decodeWindowsRelayV2BudgetLiveRead(wire, binding, key,
		1800000000001); err != nil || decoded != request {
		t.Fatalf("exact request: %v", err)
	}
	request.Nonce = strings.Repeat("0", 64)
	wire, err = json.Marshal(windowsRelayV2BudgetLiveReadEnvelope{
		Operation: "relay-v2-budget-live-read-v8", Request: request})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeWindowsRelayV2BudgetLiveRead(wire, binding, key, 1800000000001); err == nil {
		t.Fatal("changed nonce accepted under old MAC")
	}
	if windowsRelayV2BudgetLiveReadQualified {
		t.Fatal("F8 live policy read activated")
	}
}
