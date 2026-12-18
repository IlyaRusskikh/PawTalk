//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsCapacityResourceOfferBindsExactProcessPlanAndHandles(t *testing.T) {
	h := func(digit string) string { return strings.Repeat(digit, 64) }
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: h("a"),
		Generation: h("b"), RuntimeID: strings.Repeat("d", 32)}
	runtime, nonce, planDigest, stateBinding := h("c"), h("e"), h("f"), h("1")
	var secret [32]byte
	secret[0] = 9
	session := relayWindowsCapacityPlanSessionNonce(secret, runtime)
	base := map[string]any{"operation": "capacity-resources-result", "nonce": nonce,
		"runtimeInstanceID": runtime, "sessionNonce": session, "planDigest": planDigest,
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"stateBinding": stateBinding, "handles": map[string]any{
			"payload": "101", "broker": "102", "checkpointPipe": "103", "checkpointStage": "104"}}
	seal := func(record map[string]any) []byte {
		t.Helper()
		delete(record, "mac")
		wire, err := relayWindowsResourcesFrame(record, relayWindowsResourcesResponseDomain, secret)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	wire := seal(base)
	resources, gotState, offerDigest, err := decodeRelayWindowsResourcesOffer(wire,
		nonce, runtime, session, planDigest, binding, secret)
	if err != nil || gotState != stateBinding || offerDigest != relayCapacityDigest(relayWindowsResourcesOfferDomain, wire) ||
		resources.payload != 101 || resources.broker != 102 || resources.checkpointPipe != 103 || resources.checkpointStage != 104 {
		t.Fatalf("exact resource offer rejected: %v", err)
	}
	for name, changed := range map[string]string{
		"nonce": "nonce", "runtime": "runtimeInstanceID", "session": "sessionNonce",
		"plan": "planDigest", "relay": "relayID", "generation": "relayGeneration",
	} {
		t.Run(name, func(t *testing.T) {
			var altered map[string]any
			if json.Unmarshal(wire, &altered) != nil {
				t.Fatal("decode fixture")
			}
			altered[changed] = h("0")
			if _, _, _, err := decodeRelayWindowsResourcesOffer(seal(altered), nonce, runtime,
				session, planDigest, binding, secret); err == nil {
				t.Fatal("foreign resource offer accepted")
			}
		})
	}
	for name, value := range map[string]string{"duplicate handle": "101", "nondecimal": "bad", "zero": "0", "leading zero": "0105"} {
		t.Run(name, func(t *testing.T) {
			var altered map[string]any
			if json.Unmarshal(wire, &altered) != nil {
				t.Fatal("decode fixture")
			}
			altered["handles"].(map[string]any)["checkpointStage"] = value
			if _, _, _, err := decodeRelayWindowsResourcesOffer(seal(altered), nonce, runtime,
				session, planDigest, binding, secret); err == nil {
				t.Fatal("invalid handle accepted")
			}
		})
	}
	duplicate := append(wire[:len(wire)-1:len(wire)-1], []byte(`,"nonce":"`+nonce+`"}`)...)
	if _, _, _, err := decodeRelayWindowsResourcesOffer(duplicate, nonce, runtime,
		session, planDigest, binding, secret); err == nil {
		t.Fatal("duplicate JSON field accepted")
	}
}
