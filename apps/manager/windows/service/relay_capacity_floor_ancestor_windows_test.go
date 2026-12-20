//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsRelayCapacityFloorAncestorAcrossVerifiedPrepareFinalize(t *testing.T) {
	root := windowsRelayQualifiedTestDirectory(t)
	path := filepath.Join(root, "control")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openWindowsRelayFloorDirectory(path, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.close()
	key := sha256.Sum256([]byte("capacity ancestor transition test"))
	before := testWindowsFloorRaw()
	if err := dir.writeCAS([32]byte{}, before); err != nil {
		t.Fatal(err)
	}
	if err := dir.establishVerifiedLineage(testWindowsFloorOperation, key,
		func(raw []byte) bool { return bytes.Equal(raw, before) }); err != nil {
		t.Fatal(err)
	}
	project, relayID, generation := testWindowsFloorProject, strings.Repeat("d", 64), strings.Repeat("a", 64)
	anchor := map[string]any{"anchorFRevision": "1", "anchorFOperation": strings.Repeat("b", 64),
		"anchorFHead": strings.Repeat("c", 64)}
	head := relayfloor.Head{Revision: 1, Operation: strings.Repeat("b", 64), Digest: strings.Repeat("c", 64)}
	for index := 0; index < 2; index++ {
		next := relayfloor.Head{Revision: head.Revision + 1,
			Operation: strings.Repeat(string(rune('e'+index)), 64),
			Digest:    strings.Repeat(string(rune('1'+index)), 64)}
		command := relayfloor.Command{Kind: relayfloor.Prepare, Project: project,
			RelayID: relayID, Generation: generation, Head: head, Successor: next}
		if err := dir.applyLifecycle(strings.Repeat(string(rune('3'+index*2)), 32), command, key); err != nil {
			t.Fatal(err)
		}
		pending, err := dir.readVerifiedSnapshot(key)
		if err != nil || pending.state != windowsRelayFloorClean {
			t.Fatalf("protected pending F was not verified: %v", err)
		}
		if _, err := windowsRelayCapacityProveFloorAncestor(pending, project, relayID, generation, anchor); err == nil {
			t.Fatal("unfinished Host F transition accepted")
		}
		command.Kind = relayfloor.Finalize
		if err := dir.applyLifecycle(strings.Repeat(string(rune('4'+index*2)), 32), command, key); err != nil {
			t.Fatal(err)
		}
		head = next
	}
	verified, err := dir.readVerifiedSnapshot(key)
	if err != nil || verified.state != windowsRelayFloorClean {
		t.Fatalf("protected final F was not verified: %v", err)
	}
	latest, err := windowsRelayCapacityProveFloorAncestor(verified, project, relayID, generation, anchor)
	if err != nil || latest.Authority.Committed != head || latest.Authority.Pending != nil {
		t.Fatalf("two completed F transitions were not proven: %v", err)
	}
	binding := windowsRelayWorkerBinding{Project: project, RelayID: relayID, Generation: generation}
	if !windowsRelaySuccessorPlanFContinues(verified, binding, anchor,
		strings.Repeat("c", 64), head.Digest) {
		t.Fatal("retired command F did not follow the verified Host lineage")
	}
	if windowsRelaySuccessorPlanFContinues(verified, binding, anchor,
		strings.Repeat("f", 64), head.Digest) ||
		windowsRelaySuccessorPlanFContinues(verified, binding, anchor,
			strings.Repeat("c", 64), strings.Repeat("f", 64)) {
		t.Fatal("foreign retired or current F was accepted")
	}
	changed := map[string]any{"anchorFRevision": "1", "anchorFOperation": strings.Repeat("b", 64),
		"anchorFHead": strings.Repeat("f", 64)}
	if _, err := windowsRelayCapacityProveFloorAncestor(verified, project, relayID, generation, changed); err == nil {
		t.Fatal("foreign historical F accepted")
	}
}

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
				{Phase: "INTENT", AfterRaw: afterRaw}, {Phase: "APPLIED"}}}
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
