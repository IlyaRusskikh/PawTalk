package main

import (
	"strings"
	"testing"
)

func TestCommunityDisclosureGuardProbeClosesWithDrainDirtyAndUnregister(t *testing.T) {
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	guard := &communityDisclosureLedgerGuard{scope: scope, expected: head}
	live := true
	probe := &communityDisclosureGuardProbe{live: func() bool { return live }}
	if !probe.enable(guard, strings.Repeat("7", 32)) {
		t.Fatal("guard not enabled")
	}
	_, got, runtime, instance, ok := probe.snapshot()
	if !ok || got != head || runtime != strings.Repeat("7", 32) || !validHexID(instance, 64) {
		t.Fatal("live guard unavailable")
	}
	live = false
	if _, _, _, _, ok := probe.snapshot(); ok {
		t.Fatal("draining guard still available")
	}
	live = true
	guard.UnobservedCommit(nil)
	if _, _, _, _, ok := probe.snapshot(); ok {
		t.Fatal("dirty guard still available")
	}
	probe.disable()
	if _, _, _, _, ok := probe.snapshot(); ok {
		t.Fatal("unregistered guard still available")
	}
	if probe.enable(guard, strings.Repeat("8", 32)) {
		t.Fatal("dirty guard re-enabled")
	}
}
