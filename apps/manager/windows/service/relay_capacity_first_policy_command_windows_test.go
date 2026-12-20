//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWindowsRelayCapacityEmptyWitnessAcceptsNewerMatchingPolicy(t *testing.T) {
	now := time.Now()
	f := windowsRelaySchemaObservation{state: "EMPTY", revision: "1",
		operation: strings.Repeat("a", 64), digest: strings.Repeat("b", 64)}
	snapshot := &windowsRelayCapacitySignedSnapshot{sequence: 7, seenAt: now.Add(-time.Second), f: f}
	// Deny-policy capabilities carry the F head but no lifecycle state.
	proofHead := windowsRelaySchemaObservation{revision: f.revision, operation: f.operation, digest: f.digest}
	policy := &windowsRelayCapacityPolicySnapshot{seenAt: snapshot.seenAt.Add(-time.Second),
		f: proofHead, policyDigest: strings.Repeat("c", 64)}
	expected := windowsRelayFreshPinnedObservation{snapshot: snapshot, policy: policy}
	newer := &windowsRelayCapacityPolicySnapshot{seenAt: now, f: proofHead, policyDigest: policy.policyDigest}
	if !windowsRelayCapacityEmptyWitnessMatches(expected, snapshot, newer) {
		t.Fatal("a refreshed proof of the same protected F and policy was rejected")
	}
	changed := *newer
	changed.policyDigest = strings.Repeat("d", 64)
	if windowsRelayCapacityEmptyWitnessMatches(expected, snapshot, &changed) {
		t.Fatal("a different protected policy was accepted")
	}
	changed = *newer
	changed.f.revision = "2"
	if windowsRelayCapacityEmptyWitnessMatches(expected, snapshot, &changed) {
		t.Fatal("a different F revision was accepted")
	}
}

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
