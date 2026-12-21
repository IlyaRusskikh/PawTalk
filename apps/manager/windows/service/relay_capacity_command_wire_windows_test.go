//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestWindowsRelayCapacityPollSelectsOnlyCurrentCommand(t *testing.T) {
	runtime := strings.Repeat("5", 64)
	command := testWindowsRelayCapacityCommand("DRAIN", "1")
	digest, err := windowsRelayCapacityCommandDigest(command)
	if err != nil {
		t.Fatal(err)
	}
	record := func(phase string) []map[string]any {
		return []map[string]any{{"phase": phase, "command": command, "commandDigest": digest}}
	}
	currentF := func(map[string]any) bool { return true }
	policy := func(map[string]any) bool { return true }
	phase, selected, selectedDigest, err := windowsRelayCapacityPollCommand(nil, runtime, currentF, policy)
	if err != nil || phase != "IDLE" || selected != nil || selectedDigest != windowsRelayCapacityZeroDigest {
		t.Fatal("empty journal did not remain idle")
	}
	for _, candidate := range []string{"DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED"} {
		phase, selected, selectedDigest, err = windowsRelayCapacityPollCommand(record(candidate), runtime, currentF, policy)
		if err != nil || phase != candidate || selected == nil || selectedDigest != digest {
			t.Fatalf("current %s command unavailable: %v", candidate, err)
		}
	}
	for name, records := range map[string][]map[string]any{
		"foreign runtime": record("DRAIN_INTENT"),
		"unknown phase":   record("RESET"),
	} {
		claimed := runtime
		if name == "foreign runtime" {
			claimed = strings.Repeat("8", 64)
		}
		if _, _, _, err := windowsRelayCapacityPollCommand(records, claimed, currentF, policy); err == nil {
			t.Fatalf("%s received a command", name)
		}
	}
	if _, _, _, err := windowsRelayCapacityPollCommand(record("DRAIN_INTENT"), runtime,
		func(map[string]any) bool { return false }, policy); err == nil {
		t.Fatal("stale F received a command")
	}
	command["desiredState"] = "OPEN"
	digest, err = windowsRelayCapacityCommandDigest(command)
	if err != nil {
		t.Fatal(err)
	}
	phase, selected, selectedDigest, err = windowsRelayCapacityPollCommand(record("OPEN_CONFIRMED"), runtime,
		func(map[string]any) bool { return false }, policy)
	if err != nil || phase != "IDLE" || selected != nil || selectedDigest != windowsRelayCapacityZeroDigest {
		t.Fatalf("stale confirmed OPEN was not closed for a later verified command: %s %v", phase, err)
	}
	if _, _, _, err := windowsRelayCapacityPollCommand(record("OPEN_INTENT"), runtime,
		func(map[string]any) bool { return false }, policy); err == nil {
		t.Fatal("unconfirmed OPEN ignored changed F")
	}
	for _, candidate := range []string{"OPEN_INTENT", "OPEN_CONFIRMED"} {
		if _, _, _, err := windowsRelayCapacityPollCommand(record(candidate), runtime, currentF,
			func(map[string]any) bool { return false }); err == nil {
			t.Fatalf("%s bypassed current policy", candidate)
		}
	}
}
