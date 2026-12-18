//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsRelayCapacityFloorAncestorRequiresUnbrokenGeneration(t *testing.T) {
	h := func(value string) string { return strings.Repeat(value, 64) }
	project, relayID, generation := "pawtalk-123456789abc", h("a"), h("b")
	first := relayfloor.Floor{Schema: 2, Project: project, MinimumProtocol: 1,
		Authority: relayfloor.Authority{RelayID: relayID, Generation: generation,
			Committed: relayfloor.Head{Revision: 1, Operation: h("1"), Digest: h("2")}}}
	second := first
	second.Authority.Committed = relayfloor.Head{Revision: 2, Operation: h("3"), Digest: h("4")}
	encode := func(floor relayfloor.Floor) []byte {
		t.Helper()
		raw, err := json.Marshal(floor)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := relayfloor.Decode(raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	makeSnapshot := func(after relayfloor.Floor) windowsRelayFloorSnapshot {
		firstRaw, afterRaw := encode(first), encode(after)
		return windowsRelayFloorSnapshot{state: windowsRelayFloorClean, raw: afterRaw,
			records: []windowsRelayFloorLineageRecord{{Phase: "BASELINE", AfterRaw: firstRaw},
				{Phase: "APPLIED", AfterRaw: afterRaw}}}
	}
	anchor := map[string]any{"anchorFRevision": "1", "anchorFOperation": h("1"), "anchorFHead": h("2")}
	if current, err := windowsRelayCapacityProveFloorAncestor(makeSnapshot(second), project, relayID, generation, anchor); err != nil || current.Authority.Committed != second.Authority.Committed {
		t.Fatalf("historical F was not proven: %v", err)
	}
	foreign := second
	foreign.Authority.Generation = h("f")
	if _, err := windowsRelayCapacityProveFloorAncestor(makeSnapshot(foreign), project, relayID, generation, anchor); err == nil {
		t.Fatal("anchor crossed a generation reset")
	}
	rollback := first
	rollback.Authority.Committed.Digest = h("f")
	if _, err := windowsRelayCapacityProveFloorAncestor(makeSnapshot(rollback), project, relayID, generation, anchor); err == nil {
		t.Fatal("same-revision F replacement accepted")
	}
	changedAnchor := map[string]any{"anchorFRevision": "1", "anchorFOperation": h("1"), "anchorFHead": h("f")}
	if _, err := windowsRelayCapacityProveFloorAncestor(makeSnapshot(second), project, relayID, generation, changedAnchor); err == nil {
		t.Fatal("unknown historical F accepted")
	}
}
