//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayCapacityFirstPolicyCommandIsExact(t *testing.T) {
	valid, err := json.Marshal(windowsRelayCapacityFirstPolicyCommand{
		Action: "commit-first-policy-native", Project: "pawtalk-123456789abc",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseWindowsRelayCapacityFirstPolicyCommand(string(valid)); !ok {
		t.Fatal("exact command rejected")
	}
	for _, raw := range []string{
		strings.Replace(string(valid), "commit-first-policy-native", "select-capacity-plan-native", 1),
		strings.Replace(string(valid), `"action":`, `"action":"commit-first-policy-native","action":`, 1),
		strings.Replace(string(valid), strings.Repeat("a", 64), strings.Repeat("A", 64), 1),
		strings.Replace(string(valid), `"project":"pawtalk-123456789abc"`, `"project":"bad/project"`, 1),
		" " + string(valid),
	} {
		if _, ok := parseWindowsRelayCapacityFirstPolicyCommand(raw); ok {
			t.Fatalf("malformed first policy command accepted: %s", raw)
		}
	}
}

func TestWindowsRelayCapacityFirstPolicyRequiresPinnedOwner(t *testing.T) {
	command, _ := json.Marshal(windowsRelayCapacityFirstPolicyCommand{
		Action: "commit-first-policy-native", Project: "pawtalk-123456789abc",
		RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
	})
	if _, err := (*windowsRelayResidentOwner)(nil).commitFirstCapacityPolicyNative(
		t.Context(), string(command), func() bool { return true }); err == nil {
		t.Fatal("missing native owner accepted")
	}
}
