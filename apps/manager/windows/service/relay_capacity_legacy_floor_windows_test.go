//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Matches the schema-2/provisioned Python fixture in
// manager_windows_relay_candidate_test.py, with a clean committed F.
func testWindowsRelayLegacyFloorSnapshot(t *testing.T) (windowsRelayQualifiedInstalledPlan,
	windowsRelaySchemaObservation, []byte, []byte, []byte) {
	t.Helper()
	project := "pawtalk-123456789abc"
	archive := strings.Repeat("6", 64)
	installed, _ := json.Marshal(map[string]any{"project": project, "windows": map[string]any{"sha256": archive},
		"localPackage": false})
	operation, digest := strings.Repeat("3", 64), strings.Repeat("4", 64)
	floor, _ := json.Marshal(map[string]any{"schema": 2, "project": project, "minimumProtocol": 2,
		"authority": map[string]any{"relayId": strings.Repeat("1", 64), "generation": strings.Repeat("2", 64),
			"pending": nil, "committed": map[string]any{"revision": 2, "operation": operation, "digest": digest}}})
	marker, _ := json.Marshal(map[string]any{"schema": 1, "project": project})
	installedHash, floorHash := sha256.Sum256(installed), sha256.Sum256(floor)
	plan := windowsRelayQualifiedInstalledPlan{binding: windowsRelayWorkerBinding{Project: project,
		RelayID: strings.Repeat("1", 64), Generation: strings.Repeat("2", 64)},
		stateBinding: hex.EncodeToString(installedHash[:]), floorSHA256: hex.EncodeToString(floorHash[:]),
		archiveSHA256: archive}
	return plan, windowsRelaySchemaObservation{"ABSENT", "2", operation, digest}, installed, floor, marker
}

func TestWindowsRelayLegacyFloorSnapshotAgreesWithPythonReader(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("Python Manager fixture runner is unavailable")
	}
	plan, expected, installed, floor, marker := testWindowsRelayLegacyFloorSnapshot(t)
	if err := verifyWindowsRelayCapacityLegacyFloorSnapshot(plan, expected, installed, floor, marker, ""); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for name, raw := range map[string][]byte{"installed.json": installed,
		"relay-recovery-floor.json": floor, "relay-recovery-provisioned.json": marker} {
		if err := os.WriteFile(filepath.Join(root, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	script := `import json,sys
from pathlib import Path
from pawtalk_manager import release
root=Path(sys.argv[1])
state=json.loads((root/'installed.json').read_text())
release.RELAY_RECOVERY_ARTIFACTS['windows'][state['windows']['sha256']]=2
floor=release.read_relay_recovery_floor(root)
release.require_relay_recovery_artifact(floor,state,windows=True)
head=floor['authority']['committed']
assert floor['project']==sys.argv[2] and str(head['revision'])==sys.argv[3]
assert head['operation']==sys.argv[4] and head['digest']==sys.argv[5]
`
	command := exec.Command(python, "-c", script, root, plan.binding.Project,
		expected.revision, expected.operation, expected.digest)
	command.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join("..", "..", "linux"),
		"PYTHONDONTWRITEBYTECODE=1")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Python recovery floor reader disagrees: %v: %s", err, output)
	}
}

func TestWindowsRelayLegacyFloorSnapshotMatchesPythonShapeAndRejectsChange(t *testing.T) {
	plan, expected, installed, floor, marker := testWindowsRelayLegacyFloorSnapshot(t)
	if err := verifyWindowsRelayCapacityLegacyFloorSnapshot(plan, expected, installed, floor, marker, ""); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name                     string
		plan                     windowsRelayQualifiedInstalledPlan
		installed, floor, marker []byte
	}{
		{"rolled back F", plan, installed, []byte(strings.Replace(string(floor), `"revision":2`, `"revision":1`, 1)), marker},
		{"foreign installed", plan, []byte(strings.Replace(string(installed), plan.binding.Project, "pawtalk-ffffffffffff", 1)), floor, marker},
		{"foreign floor", plan, installed, []byte(strings.Replace(string(floor), plan.binding.Project, "pawtalk-ffffffffffff", 1)), marker},
		{"torn marker", plan, installed, floor, marker[:len(marker)-1]},
		{"missing marker", plan, installed, floor, nil},
		{"duplicate marker", plan, installed, floor, []byte(`{"schema":1,"schema":1,"project":"` + plan.binding.Project + `"}`)},
		{"replaced artifact", plan, []byte(strings.Replace(string(installed), plan.archiveSHA256, strings.Repeat("9", 64), 1)), floor, marker},
		{"pending F", plan, installed, []byte(strings.Replace(string(floor), `"pending":null`, `"pending":{"revision":3}`, 1)), marker},
	} {
		t.Run(variant.name, func(t *testing.T) {
			if err := verifyWindowsRelayCapacityLegacyFloorSnapshot(variant.plan, expected,
				variant.installed, variant.floor, variant.marker, ""); err == nil {
				t.Fatal("foreign or rolled-back legacy Host floor accepted")
			}
		})
	}
	protocol3 := []byte(strings.Replace(string(floor), `"minimumProtocol":2`, `"minimumProtocol":3`, 1))
	hash := sha256.Sum256(protocol3)
	plan.floorSHA256 = hex.EncodeToString(hash[:])
	if err := verifyWindowsRelayCapacityLegacyFloorSnapshot(plan, expected,
		installed, protocol3, marker, ""); !errors.Is(err, errWindowsRelayCapacityLegacyPolicyProtocol) {
		t.Fatalf("protocol 3 did not report explicit blocker: %v", err)
	}
}
