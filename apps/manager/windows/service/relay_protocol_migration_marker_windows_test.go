//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

func testWindowsRelayMigrationMarker(kind windowsRelayMigrationKind) windowsRelayProtocolMigrationMarker {
	marker := windowsRelayProtocolMigrationMarker{Schema: 1, Kind: kind,
		Project: "pawtalk-aaaaaaaaaaaa", RelayID: strings.Repeat("1", 64),
		Generation: strings.Repeat("2", 64), ImageSHA256: strings.Repeat("3", 64),
		Predecessor:  windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
		Successor:    windowsRelayAuthorityHead{Revision: 8, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)},
		PolicyDigest: strings.Repeat("8", 64)}
	if kind == windowsRelayF7LeaseMarkerMigration {
		budget := windowsFriendDecisionF7MigrationBudget()
		marker.F7Budget = &budget
	}
	return marker
}

func TestWindowsRelayMigrationMarkerBindsExactIntent(t *testing.T) {
	key := [32]byte{1, 2, 3}
	marker := testWindowsRelayMigrationMarker(windowsRelayDecisionMigration)
	raw, err := encodeWindowsRelayProtocolMigrationMarker(marker, key)
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeWindowsRelayProtocolMigrationMarker(raw, key)
	if err != nil || read.Successor != marker.Successor || read.Kind != marker.Kind {
		t.Fatalf("exact marker rejected: %v", err)
	}
	for name, changed := range map[string][]byte{
		"wrong image":     bytes.Replace(raw, []byte(strings.Repeat("3", 64)), []byte(strings.Repeat("9", 64)), 1),
		"wrong policy":    bytes.Replace(raw, []byte(strings.Repeat("8", 64)), []byte(strings.Repeat("9", 64)), 1),
		"wrong kind":      bytes.Replace(raw, []byte(`"decision"`), []byte(`"preaccept"`), 1),
		"duplicate field": bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1),
		"extra field":     bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":1,"extra":1`), 1),
		"missing newline": bytes.TrimSuffix(raw, []byte{'\n'}),
	} {
		if _, err := decodeWindowsRelayProtocolMigrationMarker(changed, key); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	wrong := key
	wrong[0] ^= 0xff
	if _, err := decodeWindowsRelayProtocolMigrationMarker(raw, wrong); err == nil {
		t.Fatal("foreign Host key accepted")
	}
	marker.Successor.Revision++
	if _, err := encodeWindowsRelayProtocolMigrationMarker(marker, key); err == nil {
		t.Fatal("non-adjacent Host head accepted")
	}
}

func TestWindowsSuccessorPrekeyMigrationMarkerCannotMasqueradeAsDecision(t *testing.T) {
	key := [32]byte{1, 2, 3}
	marker := testWindowsRelayMigrationMarker(windowsRelaySuccessorPrekeyMigration)
	raw, err := encodeWindowsRelayProtocolMigrationMarker(marker, key)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeWindowsRelayProtocolMigrationMarker(raw, key)
	if err != nil || decoded.Kind != marker.Kind || decoded.Successor != marker.Successor || decoded.MAC == "" {
		t.Fatal("v6 marker rejected", err)
	}
	changed := marker
	changed.Kind = windowsRelayDecisionMigration
	if _, err := decodeWindowsRelayProtocolMigrationMarker(raw, [32]byte{9}); err == nil {
		t.Fatal("foreign Host key accepted v6 marker")
	}
	if changed.Kind == decoded.Kind {
		t.Fatal("v6 marker reused v5 purpose")
	}
}

func TestWindowsF7LeaseMarkerIsDistinctDurableIntent(t *testing.T) {
	key := [32]byte{1, 2, 3}
	marker := testWindowsRelayMigrationMarker(windowsRelayF7LeaseMarkerMigration)
	raw, err := encodeWindowsRelayProtocolMigrationMarker(marker, key)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeWindowsRelayProtocolMigrationMarker(raw, key)
	if err != nil || decoded.Kind != windowsRelayF7LeaseMarkerMigration || decoded.Successor != marker.Successor {
		t.Fatal("exact F7 migration marker rejected", err)
	}
	changed := bytes.Replace(raw, []byte(`"f7-lease-marker"`), []byte(`"decision"`), 1)
	if _, err := decodeWindowsRelayProtocolMigrationMarker(changed, key); err == nil {
		t.Fatal("F7 marker reused as earlier decision migration")
	}
	if _, target, ok := windowsRelayMigrationTarget(marker.Kind); !ok || target != 8 {
		t.Fatal("F7 marker did not target protocol 8")
	}
	changed = bytes.Replace(raw, []byte(`"maxEnvelopeBytes":8192`), []byte(`"maxEnvelopeBytes":65536`), 1)
	if _, err := decodeWindowsRelayProtocolMigrationMarker(changed, key); err == nil {
		t.Fatal("changed F7 Host budget accepted")
	}
	without := marker
	without.F7Budget = nil
	if _, err := encodeWindowsRelayProtocolMigrationMarker(without, key); err == nil {
		t.Fatal("F7 marker without Host budget accepted")
	}
}

func TestWindowsRelayMigrationMarkerWriteNeverReplacesIntent(t *testing.T) {
	if _, err := localWindowsRelaySystem(); err != nil {
		t.Skip("requires installed LocalSystem Manager and protected NTFS control directory")
	}
	root := windowsRelayQualifiedTestDirectory(t)
	control := filepath.Join(root, "control")
	if err := os.Mkdir(control, 0700); err != nil {
		t.Fatal(err)
	}
	lease := &windowsRelayHostOperationLease{file: windows.CurrentProcess(), control: control}
	key := [32]byte{1, 2, 3}
	marker := testWindowsRelayMigrationMarker(windowsRelayPreacceptMigration)
	if err := saveWindowsRelayProtocolMigrationMarkerHeld(lease, marker, key); err != nil {
		t.Fatal(err)
	}
	if err := saveWindowsRelayProtocolMigrationMarkerHeld(lease, marker, key); err != nil {
		t.Fatalf("exact retry rewrote or rejected marker: %v", err)
	}
	read, err := readWindowsRelayProtocolMigrationMarkerHeld(lease, marker.Kind, key)
	if err != nil || read == nil || read.Successor != marker.Successor {
		t.Fatalf("saved marker changed: %v", err)
	}
	marker.Successor.Digest = strings.Repeat("9", 64)
	if err := saveWindowsRelayProtocolMigrationMarkerHeld(lease, marker, key); err == nil {
		t.Fatal("different operation replaced durable migration intent")
	}
	read, err = readWindowsRelayProtocolMigrationMarkerHeld(lease, windowsRelayPreacceptMigration, key)
	if err != nil || read == nil || read.Successor.Digest == marker.Successor.Digest {
		t.Fatal("failed replacement changed retained marker")
	}
}

func TestWindowsRelayMigrationStartupEvidenceRequiresAppliedAdvance(t *testing.T) {
	for _, protocol := range []int{1, 2, 3} {
		if required, valid := windowsRelayMigrationEvidenceRequirement(protocol, windowsRelayPreacceptMigration); !valid || required {
			t.Fatalf("pre-migration protocol %d incorrectly requires v4 marker", protocol)
		}
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(4, windowsRelayPreacceptMigration); !valid || !required {
		t.Fatal("v4 startup has no preaccept marker gate")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(4, windowsRelayDecisionMigration); !valid || required {
		t.Fatal("v4 startup incorrectly requires v5 marker")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(5, windowsRelayDecisionMigration); !valid || !required {
		t.Fatal("v5 startup has no decision marker gate")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(6, windowsRelaySuccessorPrekeyMigration); !valid || !required {
		t.Fatal("v6 startup has no successor prekey marker gate")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(5, windowsRelaySuccessorPrekeyMigration); !valid || required {
		t.Fatal("v5 startup incorrectly requires v6 marker")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(7, windowsRelaySuccessorPrekeyMigration); !valid || !required {
		t.Fatal("protocol 7 bypassed retained successor-prekey evidence")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(7, windowsRelayF7LeaseMarkerMigration); !valid || required {
		t.Fatal("protocol 7 incorrectly requires v8 marker")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(8, windowsRelayF7LeaseMarkerMigration); !valid || !required {
		t.Fatal("protocol 8 bypassed retained F7 marker evidence")
	}
	if required, valid := windowsRelayMigrationEvidenceRequirement(9, windowsRelayF7LeaseMarkerMigration); valid || !required {
		t.Fatal("unqualified future protocol accepted")
	}
	marker := testWindowsRelayMigrationMarker(windowsRelayPreacceptMigration)
	predecessor := windowsRelayMigrationFloorHead(marker.Predecessor)
	successor := windowsRelayMigrationFloorHead(marker.Successor)
	floor := relayfloor.Floor{Schema: 2, Project: marker.Project, MinimumProtocol: 3,
		Authority: relayfloor.Authority{RelayID: marker.RelayID,
			Generation: marker.Generation, Committed: predecessor, Pending: &successor}}
	before, err := json.Marshal(floor)
	if err != nil {
		t.Fatal(err)
	}
	command := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: marker.Project,
		RelayID: marker.RelayID, Generation: marker.Generation,
		Head: predecessor, Successor: successor, TargetProtocol: 4}
	after, err := relayfloor.Plan(before, command)
	if err != nil {
		t.Fatal(err)
	}
	operation, err := windowsRelayMigrationHostOperation(marker, "advance")
	if err != nil {
		t.Fatal(err)
	}
	intent := windowsRelayFloorLineageRecord{Phase: "INTENT", Operation: operation,
		Command: &command, BeforeRaw: before, AfterRaw: after}
	if windowsRelayMigrationEvidenceInLineage(windowsRelayFloorSnapshot{
		records: []windowsRelayFloorLineageRecord{intent}}, marker) {
		t.Fatal("dangling Host intent counted as completed migration")
	}
	applied := windowsRelayFloorLineageRecord{Phase: "APPLIED", Operation: operation}
	snapshot := windowsRelayFloorSnapshot{raw: after,
		records: []windowsRelayFloorLineageRecord{intent, applied}, state: windowsRelayFloorClean}
	if !windowsRelayMigrationEvidenceInLineage(snapshot, marker) {
		t.Fatal("exact completed Host ADVANCE not found")
	}
	marker.Successor.Digest = strings.Repeat("f", 64)
	if windowsRelayMigrationEvidenceInLineage(snapshot, marker) {
		t.Fatal("foreign signed marker accepted against Host lineage")
	}
}
