//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
)

var errWindowsRelayCapacityLegacyFloor = errors.New("Windows Relay legacy F changed before operator intent")
var errWindowsRelayCapacityLegacyPolicyProtocol = errors.New("Windows Relay deny-policy proof does not match the Host protocol")

// The caller holds operation.lock. The installed plan was qualified by the
// shipped Python Manager, including its exact artifact allowlist; both file
// hashes are retained from that qualification. This read creates no key and
// performs no Server or Python IPC while the lock is held.
func verifyWindowsRelayCapacityLegacyFloorHeld(lease *windowsRelayHostOperationLease,
	selectedRoot string, plan windowsRelayQualifiedInstalledPlan,
	expected windowsRelaySchemaObservation, policyDigest string) error {
	return verifyWindowsRelayCapacityLegacyFloorHeldWithStage(lease, selectedRoot, plan,
		expected, policyDigest, nil)
}

func verifyWindowsRelayCapacityLegacyFloorHeldWithStage(lease *windowsRelayHostOperationLease,
	selectedRoot string, plan windowsRelayQualifiedInstalledPlan,
	expected windowsRelaySchemaObservation, policyDigest string, stage func(uint32)) error {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	if lease == nil || lease.file == 0 || !windowsRelayFloorMatchesSelectedRoot(lease.control, selectedRoot) ||
		plan.native || plan.root != selectedRoot || !windowsRelayLaunchHex(plan.stateBinding, 64) ||
		!windowsRelayLaunchHex(plan.floorSHA256, 64) || !windowsRelayLaunchHex(expected.operation, 64) ||
		!windowsRelayLaunchHex(expected.digest, 64) || !validWindowsRelayCapacityDecimal(expected.revision) ||
		expected.state != "ABSENT" || !windowsRelayCapacityOperatorFreshArtifacts(lease.control) {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(15)
	installed, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "installed.json"),
		4*1024*1024, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(16)
	floor, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "relay-recovery-floor.json"),
		4096, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(17)
	marker, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "relay-recovery-provisioned.json"),
		4096, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(18)
	if err := verifyWindowsRelayCapacityLegacyFloorSnapshotWithStage(plan, expected,
		installed, floor, marker, policyDigest, stage); err != nil {
		return err
	}
	if policyDigest != "" {
		if err := verifyWindowsRelayCapacityDenyPolicyHeld(lease, plan.binding.Project,
			plan.binding.RelayID, plan.binding.Generation, expected, policyDigest); err != nil {
			return err
		}
		return nil
	}
	for _, name := range []string{"relay-deny-policy-key-v1", "relay-deny-policy-activated-v1.json",
		"relay-deny-policy-v1.json"} {
		if _, err := os.Lstat(filepath.Join(lease.control, name)); !errors.Is(err, os.ErrNotExist) {
			return errWindowsRelayCapacityLegacyFloor
		}
	}
	return nil
}

func verifyWindowsRelayCapacityLegacyFloorSnapshot(plan windowsRelayQualifiedInstalledPlan,
	expected windowsRelaySchemaObservation, installed, floor, marker []byte, policyDigest string) error {
	return verifyWindowsRelayCapacityLegacyFloorSnapshotWithStage(plan, expected,
		installed, floor, marker, policyDigest, nil)
}

func verifyWindowsRelayCapacityLegacyFloorSnapshotWithStage(plan windowsRelayQualifiedInstalledPlan,
	expected windowsRelaySchemaObservation, installed, floor, marker []byte, policyDigest string,
	stage func(uint32)) error {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	installedHash := sha256.Sum256(installed)
	if hex.EncodeToString(installedHash[:]) != plan.stateBinding || rejectDuplicateJSON(installed) != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	installedFields, err := windowsRelayPlanJSONObject(installed)
	if err != nil || len(installedFields["project"]) == 0 || len(installedFields["windows"]) == 0 ||
		len(installedFields["localPackage"]) != 0 && !bytes.Equal(installedFields["localPackage"], []byte("false")) {
		return errWindowsRelayCapacityLegacyFloor
	}
	var project string
	if !windowsRelayPlanString(installedFields["project"], &project) || project != plan.binding.Project {
		return errWindowsRelayCapacityLegacyFloor
	}
	packageFields, err := windowsRelayPlanJSONObject(installedFields["windows"])
	if err != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	var installedArtifact string
	if !windowsRelayPlanString(packageFields["sha256"], &installedArtifact) ||
		installedArtifact != plan.archiveSHA256 {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(19)
	if len(floor) > 4096 || rejectDuplicateJSON(floor) != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	floorHash := sha256.Sum256(floor)
	if hex.EncodeToString(floorHash[:]) != plan.floorSHA256 {
		return errWindowsRelayCapacityLegacyFloor
	}
	fields, err := windowsRelayPlanJSONObject(floor)
	if err != nil || len(fields) != 4 || !bytes.Equal(fields["schema"], []byte("2")) ||
		!windowsRelayPlanString(fields["project"], &project) || project != plan.binding.Project {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(20)
	var minimum uint64
	if json.Unmarshal(fields["minimumProtocol"], &minimum) != nil || minimum == 0 {
		return errWindowsRelayCapacityLegacyFloor
	}
	if minimum > 3 || (minimum == 3 && !windowsRelayLaunchHex(policyDigest, 64)) ||
		(minimum < 3 && policyDigest != "") {
		return errWindowsRelayCapacityLegacyPolicyProtocol
	}
	mark(21)
	authority, err := windowsRelayPlanJSONObject(fields["authority"])
	if err != nil || len(authority) != 4 || !bytes.Equal(authority["pending"], []byte("null")) ||
		!windowsRelayPlanString(authority["relayId"], &project) || project != plan.binding.RelayID ||
		!windowsRelayPlanString(authority["generation"], &project) || project != plan.binding.Generation {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(22)
	head, err := windowsRelayPlanJSONObject(authority["committed"])
	if err != nil || len(head) != 3 || !bytes.Equal(head["revision"], []byte(expected.revision)) ||
		!windowsRelayPlanString(head["operation"], &project) || project != expected.operation ||
		!windowsRelayPlanString(head["digest"], &project) || project != expected.digest {
		return errWindowsRelayCapacityLegacyFloor
	}
	if _, err := strconv.ParseUint(expected.revision, 10, 64); err != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(23)
	if len(marker) > 4096 || rejectDuplicateJSON(marker) != nil {
		return errWindowsRelayCapacityLegacyFloor
	}
	provision, err := windowsRelayPlanJSONObject(marker)
	if err != nil || len(provision) != 2 || !bytes.Equal(provision["schema"], []byte("1")) ||
		!windowsRelayPlanString(provision["project"], &project) || project != plan.binding.Project {
		return errWindowsRelayCapacityLegacyFloor
	}
	mark(24)
	return nil
}
