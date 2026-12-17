//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func fixtureWindowsRelayNativeTransition(t *testing.T) ([]byte, windowsRelayWorkerBinding, [32]byte) {
	t.Helper()
	binding := windowsRelayWorkerBinding{Project: testWindowsFloorProject,
		RelayID: strings.Repeat("d", 64), Generation: strings.Repeat("a", 64), RuntimeID: strings.Repeat("1", 32)}
	var secret [32]byte
	for index := range secret {
		secret[index] = 17
	}
	request := map[string]any{
		"project": binding.Project, "relayId": binding.RelayID, "generation": binding.Generation,
		"runtimeId": binding.RuntimeID, "nonce": strings.Repeat("2", 64), "action": "prepare",
		"predecessor": map[string]any{"revision": 1, "operation": strings.Repeat("b", 64), "digest": strings.Repeat("c", 64)},
		"successor":   map[string]any{"revision": 2, "operation": strings.Repeat("e", 64), "digest": strings.Repeat("f", 64)},
		"issuedAtMs":  1000, "expiresAtMs": 5000,
		// Fixed vector from the existing Python Host contract, not this Go MAC helper.
		"mac": "c0ccffed4bc9dc7e83a1bf1f84de2247af863bedfdfb5c1f3ac41a50a4eb0ee7",
	}
	wire, err := json.Marshal(map[string]any{"operation": "transition", "request": request})
	if err != nil {
		t.Fatal(err)
	}
	return wire, binding, secret
}

func TestWindowsRelayNativeTransitionMatchesPythonContract(t *testing.T) {
	wire, binding, secret := fixtureWindowsRelayNativeTransition(t)
	verified, err := verifyWindowsRelayNativeTransition(wire, binding, secret, 2000)
	if err != nil || verified.command.Kind != relayfloor.Prepare || verified.command.Head.Revision != 1 ||
		verified.command.Successor.Revision != 2 || verified.deadline != 5000 ||
		verified.operation != "b6836d5ef900d49c00d210b78ab08857" {
		t.Fatalf("valid signed transition rejected: %+v, %v", verified, err)
	}
	responseMAC, err := windowsRelayHostFrameMAC(secret, windowsRelayTransitionResponseDomain, verified.fields)
	if err != nil || hex.EncodeToString(responseMAC) != "3c2056c10aea3cc4564982935e2cc9a4a77ecff5b7adc446715e3ae36cf40fef" {
		t.Fatalf("response contract differs from Python: %v", err)
	}
	retryWire := strings.Replace(string(wire), strings.Repeat("2", 64), strings.Repeat("3", 64), 1)
	retryWire = strings.Replace(retryWire,
		"c0ccffed4bc9dc7e83a1bf1f84de2247af863bedfdfb5c1f3ac41a50a4eb0ee7",
		"355360b84359a7170ee3c544e4828cb3ab0c5413c420809177cbb34aa34ffada", 1)
	retry, err := verifyWindowsRelayNativeTransition([]byte(retryWire), binding, secret, 2000)
	if err != nil || retry.operation != verified.operation || retry.command != verified.command {
		t.Fatalf("fresh signed nonce changed the durable operation: %v", err)
	}
	for _, variant := range []string{"foreign scope", "wrong mac", "expired", "early", "extra field", "duplicate", "wrong action", "wrong head", "wrong operation"} {
		t.Run(variant, func(t *testing.T) {
			candidate := append([]byte(nil), wire...)
			selected := binding
			now := uint64(2000)
			switch variant {
			case "foreign scope":
				selected.RelayID = strings.Repeat("0", 64)
			case "wrong mac":
				candidate = []byte(strings.Replace(string(candidate), "c0ccffed", "00000000", 1))
			case "expired":
				now = 5000
			case "early":
				now = 999
			case "extra field":
				candidate = []byte(strings.Replace(string(candidate), `"action":"prepare"`, `"action":"prepare","role":"owner"`, 1))
			case "duplicate":
				candidate = []byte(strings.Replace(string(candidate), `"action":"prepare"`, `"action":"prepare","action":"prepare"`, 1))
			case "wrong action":
				candidate = []byte(strings.Replace(string(candidate), `"action":"prepare"`, `"action":"reset"`, 1))
			case "wrong head":
				candidate = []byte(strings.Replace(string(candidate), `"revision":2`, `"revision":3`, 1))
			case "wrong operation":
				candidate = []byte(strings.Replace(string(candidate), `"operation":"transition"`, `"operation":"genesis"`, 1))
			}
			if _, err := verifyWindowsRelayNativeTransition(candidate, selected, secret, now); err == nil {
				t.Fatal("foreign or changed transition accepted")
			}
		})
	}
}

func TestWindowsRelayNativeGenesisMatchesPythonContract(t *testing.T) {
	_, binding, secret := fixtureWindowsRelayNativeTransition(t)
	request := map[string]any{
		"project": binding.Project, "relayId": binding.RelayID, "generation": binding.Generation,
		"runtimeId": binding.RuntimeID, "nonce": strings.Repeat("2", 64),
		"head":       map[string]any{"revision": 1, "operation": strings.Repeat("b", 64), "digest": strings.Repeat("c", 64)},
		"issuedAtMs": 1000, "expiresAtMs": 5000,
		"mac": "42b1e691ee00f5ac8a0b0d34a337e5f4497b8a27c9a92925c808b4a268f21829",
	}
	wire, err := json.Marshal(map[string]any{"operation": "genesis", "request": request})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifyWindowsRelayNativeHeadRequest(wire, binding, secret, 2000)
	if err != nil || verified.command.Kind != relayfloor.SpendGenesis ||
		verified.operation != "3166ac010ab3ad465396c543738a9ad3" {
		t.Fatalf("valid signed genesis rejected: %+v, %v", verified, err)
	}
	responseMAC, err := windowsRelayHostFrameMAC(secret, verified.responseDomain, verified.fields)
	if err != nil || hex.EncodeToString(responseMAC) != "e4876237bdd97caa5fb9fd1f7634e0947b0ae0baa1906078abaa4b3160fe298a" {
		t.Fatalf("genesis response contract differs from Python: %v", err)
	}
	observation := strings.Replace(string(wire), `"operation":"genesis"`, `"operation":"observe"`, 1)
	observation = strings.Replace(observation, "42b1e691ee00f5ac8a0b0d34a337e5f4497b8a27c9a92925c808b4a268f21829",
		"affb588f115408e8900de50396a34377574a9002a9644f42cb54779ea947877e", 1)
	observed, err := verifyWindowsRelayNativeHeadRequest([]byte(observation), binding, secret, 2000)
	if err != nil || observed.command.Kind != "" || observed.operation != "" {
		t.Fatalf("valid signed observation rejected: %+v, %v", observed, err)
	}
	responseMAC, err = windowsRelayHostFrameMAC(secret, observed.responseDomain, observed.fields)
	if err != nil || hex.EncodeToString(responseMAC) != "86819c991ea674c4a064d2c6e1c6f7bbf260e571cf309d6d0474e88324724cef" {
		t.Fatalf("observation response contract differs from Python: %v", err)
	}
	for _, variant := range []string{"wrong head", "wrong mac", "extra field", "expired", "foreign scope"} {
		t.Run(variant, func(t *testing.T) {
			candidate := append([]byte(nil), wire...)
			selected := binding
			now := uint64(2000)
			switch variant {
			case "wrong head":
				candidate = []byte(strings.Replace(string(candidate), `"revision":1`, `"revision":2`, 1))
			case "wrong mac":
				candidate = []byte(strings.Replace(string(candidate), "42b1e691", "00000000", 1))
			case "extra field":
				candidate = []byte(strings.Replace(string(candidate), `"mac":"`, `"role":"owner","mac":"`, 1))
			case "expired":
				now = 5000
			case "foreign scope":
				selected.RelayID = strings.Repeat("0", 64)
			}
			if _, err := verifyWindowsRelayNativeHeadRequest(candidate, selected, secret, now); err == nil {
				t.Fatal("foreign or changed genesis accepted")
			}
		})
	}
}
