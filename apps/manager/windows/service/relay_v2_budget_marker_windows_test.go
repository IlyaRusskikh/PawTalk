//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"pawtalk/manager-host/relayfloor"
)

func TestWindowsRelayV2BudgetMarkerBindsExactApprovalAndHead(t *testing.T) {
	var key [32]byte
	key[0] = 9
	marker := windowsRelayV2BudgetMigrationMarker{
		Schema: 1, Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), ImageSHA256: strings.Repeat("c", 64),
		Predecessor: windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("d", 64),
			Digest: strings.Repeat("e", 64)},
		Successor: windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64),
			Digest: strings.Repeat("2", 64)},
		DenyDigest: strings.Repeat("3", 64), SplitDigest: strings.Repeat("4", 64),
		ApprovalDigest: strings.Repeat("5", 64),
	}
	raw, err := encodeWindowsRelayV2BudgetMarker(marker, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeWindowsRelayV2BudgetMarker(raw, key); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"approvalDigest", "splitDigest", "denyPolicyDigest"} {
		var value map[string]any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		value[field] = strings.Repeat("9", 64)
		changed, _ := json.Marshal(value)
		if _, err := decodeWindowsRelayV2BudgetMarker(append(changed, '\n'), key); err == nil {
			t.Fatalf("accepted changed %s", field)
		}
	}
	for _, changed := range [][]byte{
		bytes.Replace(raw, []byte(`"revision":6`), []byte(`"revision":7`), 1),
		bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1),
		bytes.TrimSuffix(raw, []byte{'\n'}),
	} {
		if _, err := decodeWindowsRelayV2BudgetMarker(changed, key); err == nil {
			t.Fatal("accepted changed or noncanonical Host intent")
		}
	}
	other := key
	other[0]++
	if _, err := decodeWindowsRelayV2BudgetMarker(raw, other); err == nil {
		t.Fatal("accepted marker under another Host key")
	}
}

func TestWindowsRelayV2OldGenerationEvidenceCannotOpenResetGeneration(t *testing.T) {
	marker := windowsRelayV2BudgetMigrationMarker{
		Schema: 1, Project: "pawtalk-000000000001", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), ImageSHA256: strings.Repeat("c", 64),
		Predecessor: windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("d", 64),
			Digest: strings.Repeat("e", 64)},
		Successor: windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64),
			Digest: strings.Repeat("2", 64)},
		DenyDigest: strings.Repeat("3", 64), SplitDigest: strings.Repeat("4", 64),
		ApprovalDigest: strings.Repeat("5", 64),
	}
	physical, err := windowsRelayV2PhysicalConfigDigest(marker.SplitDigest, "1024")
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := windowsRelayV2BrokerCheckpoint{Schema: 1, Project: marker.Project,
		RelayID: marker.RelayID, Generation: marker.Generation, ImageSHA256: marker.ImageSHA256,
		Predecessor: marker.Predecessor, Successor: marker.Successor,
		SplitDigest: marker.SplitDigest, ApprovalDigest: marker.ApprovalDigest,
		MaxEnvelope: "1024", PhysicalDigest: physical, ReceiptSHA256: strings.Repeat("6", 64)}
	predecessor := windowsRelayMigrationFloorHead(marker.Predecessor)
	successor := windowsRelayMigrationFloorHead(marker.Successor)
	beforeFloor := relayfloor.Floor{Schema: 2, Project: marker.Project, MinimumProtocol: 6,
		Authority: relayfloor.Authority{RelayID: marker.RelayID, Generation: marker.Generation,
			Committed: predecessor, Pending: &successor}}
	before, err := json.Marshal(beforeFloor)
	if err != nil {
		t.Fatal(err)
	}
	command := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: marker.Project,
		RelayID: marker.RelayID, Generation: marker.Generation,
		Head: predecessor, Successor: successor, TargetProtocol: 7}
	after, err := relayfloor.Plan(before, command)
	if err != nil {
		t.Fatal(err)
	}
	operation, err := windowsRelayV2BudgetHostOperation(marker, "advance")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := windowsRelayFloorSnapshot{state: windowsRelayFloorClean,
		records: []windowsRelayFloorLineageRecord{
			{Phase: "INTENT", Operation: operation, Command: &command, BeforeRaw: before, AfterRaw: after},
			{Phase: "APPLIED", Operation: operation},
		}}
	current := beforeFloor
	current.MinimumProtocol = 7
	current.Authority.Committed = successor
	current.Authority.Pending = nil
	if !windowsRelayV2BudgetCurrentGenerationEvidence(snapshot, current, &marker, &checkpoint) {
		t.Fatal("exact completed original-generation migration evidence was rejected")
	}
	current.Authority.Generation = strings.Repeat("7", 64)
	if windowsRelayV2BudgetCurrentGenerationEvidence(snapshot, current, &marker, &checkpoint) {
		t.Fatal("old-generation marker and broker checkpoint opened the reset generation")
	}
}
