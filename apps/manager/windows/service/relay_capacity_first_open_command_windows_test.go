//go:build windows

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRelayFirstOpenRequiresSeparateCanonicalAction(t *testing.T) {
	command := windowsRelayCapacityFirstOpenCommand{Action: "begin-first-open-native",
		Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64)}
	raw, _ := json.Marshal(command)
	if parsed, ok := parseWindowsRelayCapacityFirstOpenCommand(string(raw)); !ok || parsed != command {
		t.Fatal("exact first OPEN operator command rejected")
	}
	for _, candidate := range []string{
		strings.Replace(string(raw), "begin-first-open-native", "commit-first-policy-native", 1),
		strings.Replace(string(raw), `"action":`, `"action":"begin-first-open-native","action":`, 1),
		string(raw) + " ",
	} {
		if _, ok := parseWindowsRelayCapacityFirstOpenCommand(candidate); ok {
			t.Fatal("ambiguous or wrong action accepted")
		}
	}
	if _, err := (*windowsRelayResidentOwner)(nil).beginFirstCapacityOpenNative(context.Background(), string(raw),
		func() bool { return true }); err == nil {
		t.Fatal("missing pinned Community accepted")
	}
}

func TestWindowsRelayFirstOpenRejectsReplacedSignedBudgetObservation(t *testing.T) {
	session := &windowsRelayCommunityAuthoritySession{capacitySequence: 4,
		capacityObserved: []byte(`{"wireVersion":"3","brokerBudgets":{"state":"PINNED"}}`)}
	original := append([]byte(nil), session.capacityObserved...)
	if !windowsRelaySameSignedCapacityObservation(session, 4, original) {
		t.Fatal("original signed observation rejected")
	}
	session.capacitySequence = 5
	if windowsRelaySameSignedCapacityObservation(session, 4, original) {
		t.Fatal("newer same-F observation accepted")
	}
	session.capacitySequence = 4
	session.capacityObserved = []byte(`{"wireVersion":"3","brokerBudgets":{"state":"CHANGED"}}`)
	if windowsRelaySameSignedCapacityObservation(session, 4, original) {
		t.Fatal("changed budget bytes accepted under old sequence")
	}
}
