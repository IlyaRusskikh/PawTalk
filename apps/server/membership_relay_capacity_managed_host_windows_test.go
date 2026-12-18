//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestWindowsManagedCapacityCommandRequiresExactSession(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	runtime := strings.Repeat("a", 64)
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("b", 64),
		Generation: strings.Repeat("c", 64), RuntimeID: strings.Repeat("d", 32)}
	nonce := relayWindowsCapacityPlanSessionNonce(secret, runtime)
	command := &relayCapacityCommand{record: map[string]any{
		"runtimeInstanceID": runtime, "sessionNonce": nonce,
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
	}}
	if !relayWindowsCapacityCommandBound(command, binding, runtime, nonce) {
		t.Fatal("exact command rejected")
	}
	for name, changed := range map[string]string{
		"runtime": "runtimeInstanceID", "session": "sessionNonce",
		"relay": "relayID", "generation": "relayGeneration",
	} {
		t.Run(name, func(t *testing.T) {
			copy := &relayCapacityCommand{record: make(map[string]any, len(command.record))}
			for k, v := range command.record {
				copy.record[k] = v
			}
			copy.record[changed] = strings.Repeat("e", 64)
			if relayWindowsCapacityCommandBound(copy, binding, runtime, nonce) {
				t.Fatal("foreign command accepted")
			}
		})
	}
	if relayWindowsCapacityCommandBound(nil, binding, runtime, nonce) ||
		relayWindowsCapacityCommandBound(command, binding, runtime, "") {
		t.Fatal("missing command or session accepted")
	}
}
