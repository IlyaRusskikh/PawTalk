//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestWindowsRelayReadyStartIntentConsumesExactRetiredHead(t *testing.T) {
	lease, identity, _, _, owner := testWindowsRelayCapacityCommittedSchema(t)
	retired := map[string]any{"phase": "RETIRED", "project": identity.record.Project,
		"hostAuthorityID": identity.record.HostAuthorityID,
		"authorityEpoch":  identity.record.AuthorityEpoch,
		"recordDigest":    strings.Repeat("a", 64)}
	if err := writeWindowsRelayReadyStartIntent(lease, owner, identity.record, retired); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsRelayReadyStartIntent(lease, owner, identity.record, retired); err == nil {
		t.Fatal("the same retired head started a successor twice")
	}
	changed := make(map[string]any, len(retired))
	for key, value := range retired {
		changed[key] = value
	}
	changed["hostAuthorityID"] = strings.Repeat("b", 64)
	if err := writeWindowsRelayReadyStartIntent(lease, owner, identity.record, changed); err == nil {
		t.Fatal("foreign Host identity consumed a start intent")
	}
}
