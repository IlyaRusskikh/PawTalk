package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayIntakeCannotSelectLifecycleRestart(t *testing.T) {
	base := windowsRelayIntakeCommand{
		Head:      windowsRelayAuthorityHead{Revision: 1, Operation: strings.Repeat("1", 64), Digest: strings.Repeat("2", 64)},
		Operation: strings.Repeat("3", 64), RuntimeID: strings.Repeat("4", 32),
	}
	for _, action := range []string{"status", "pause", "resume"} {
		command := base
		command.Action = action
		wire, err := json.Marshal(command)
		if err != nil {
			t.Fatal(err)
		}
		if parsed, ok := parseWindowsRelayIntakeCommand(string(wire)); !ok || parsed != command {
			t.Fatalf("existing intake action %q refused", action)
		}
	}
	for _, action := range []string{"restart", "drain", "reopen"} {
		command := base
		command.Action = action
		wire, err := json.Marshal(command)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := parseWindowsRelayIntakeCommand(string(wire)); ok {
			t.Fatalf("intake action %q was treated as lifecycle authority", action)
		}
	}
}
