//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRelayWindowsCapacityPollRejectsStaleOrAlteredCommand(t *testing.T) {
	var secret [32]byte
	for index := range secret {
		secret[index] = byte(index + 1)
	}
	_, _, _, _, command, _ := testRelayCapacityCommandFixture(t)
	commandRaw, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	nonce, runtime := strings.Repeat("a", 64), relayCapacityString(command, "runtimeInstanceID")
	binding := relayHostBinding{Project: "pawtalk-123456789abc",
		RelayID:    relayCapacityString(command, "relayID"),
		Generation: relayCapacityString(command, "relayGeneration"), RuntimeID: strings.Repeat("d", 32)}
	base := relayWindowsCapacityPollResponse{Operation: "capacity-command", Nonce: nonce,
		RuntimeInstanceID: runtime, Phase: "OPEN_INTENT", CommandDigest: relayCapacityDigest(relayCapacityCommandDomain, commandRaw),
		Command: commandRaw}
	encode := func(response relayWindowsCapacityPollResponse) []byte {
		t.Helper()
		response.MAC = relayWindowsSchemaMAC(secret, relayWindowsCapacityPollDomain, response.Operation,
			response.Nonce, response.RuntimeInstanceID, response.Phase, response.CommandDigest)
		raw, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(base)
	if parsed, phase, err := decodeRelayWindowsCapacityPollResponse(raw, secret, nonce, runtime, binding); err != nil || phase != "OPEN_INTENT" || parsed == nil || parsed.digest != base.CommandDigest {
		t.Fatalf("authenticated command not decoded: %v", err)
	}
	foreign := binding
	foreign.Generation = strings.Repeat("f", 64)
	if _, _, err := decodeRelayWindowsCapacityPollResponse(raw, secret, nonce, runtime, foreign); err == nil {
		t.Fatal("foreign generation accepted")
	}
	for name, mutate := range map[string]func(*relayWindowsCapacityPollResponse){
		"wrong nonce":  func(r *relayWindowsCapacityPollResponse) { r.Nonce = strings.Repeat("b", 64) },
		"wrong phase":  func(r *relayWindowsCapacityPollResponse) { r.Phase = "DRAINED" },
		"wrong digest": func(r *relayWindowsCapacityPollResponse) { r.CommandDigest = strings.Repeat("f", 64) },
		"altered command": func(r *relayWindowsCapacityPollResponse) {
			changed := bytes.Replace(r.Command, []byte(`"desiredState":"OPEN"`), []byte(`"desiredState":"DRAIN"`), 1)
			r.Command = changed
		},
		"unknown phase": func(r *relayWindowsCapacityPollResponse) { r.Phase = "RESET" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			if _, _, err := decodeRelayWindowsCapacityPollResponse(encode(candidate), secret, nonce, runtime, binding); err == nil {
				t.Fatal("invalid command accepted")
			}
		})
	}
	idle := base
	idle.Phase, idle.CommandDigest, idle.Command = "IDLE", relayCapacityZeroDigest, nil
	if command, phase, err := decodeRelayWindowsCapacityPollResponse(encode(idle), secret, nonce, runtime, binding); err != nil || command != nil || phase != "IDLE" {
		t.Fatalf("idle response rejected: %v", err)
	}
	idle.Command = commandRaw
	if _, _, err := decodeRelayWindowsCapacityPollResponse(encode(idle), secret, nonce, runtime, binding); err == nil {
		t.Fatal("idle response carried a command")
	}
}
