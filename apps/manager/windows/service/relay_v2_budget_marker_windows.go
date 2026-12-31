//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

const windowsRelayV2BudgetMarkerFile = "relay-v2-budget-migration-v1.json"

var errWindowsRelayV2BudgetMarker = errors.New("Windows Relay v2 budget intent was rejected")

// This record is outside the Server volume. It binds the exact signed Host
// approval to the planned SQL head and the retained deny-policy projection.
type windowsRelayV2BudgetMigrationMarker struct {
	Schema         int                       `json:"schema"`
	Project        string                    `json:"project"`
	RelayID        string                    `json:"relayId"`
	Generation     string                    `json:"generation"`
	ImageSHA256    string                    `json:"imageSha256"`
	Predecessor    windowsRelayAuthorityHead `json:"predecessor"`
	Successor      windowsRelayAuthorityHead `json:"successor"`
	DenyDigest     string                    `json:"denyPolicyDigest"`
	SplitDigest    string                    `json:"splitDigest"`
	ApprovalDigest string                    `json:"approvalDigest"`
	MAC            string                    `json:"mac"`
}

func (marker windowsRelayV2BudgetMigrationMarker) valid() bool {
	return marker.Schema == 1 && windowsRelayFloorProject.MatchString(marker.Project) &&
		windowsRelayLaunchHex(marker.RelayID, 64) && windowsRelayLaunchHex(marker.Generation, 64) &&
		windowsRelayLaunchHex(marker.ImageSHA256, 64) && marker.Predecessor.valid() &&
		marker.Successor.valid() && marker.Predecessor.Revision < 1<<53-1 &&
		marker.Successor.Revision == marker.Predecessor.Revision+1 &&
		marker.Successor.Operation != marker.Predecessor.Operation &&
		windowsRelayLaunchHex(marker.DenyDigest, 64) &&
		windowsRelayLaunchHex(marker.SplitDigest, 64) &&
		windowsRelayLaunchHex(marker.ApprovalDigest, 64)
}

func (marker windowsRelayV2BudgetMigrationMarker) fields() []string {
	return []string{"1", marker.Project, marker.RelayID, marker.Generation,
		marker.ImageSHA256, strconv.FormatUint(marker.Predecessor.Revision, 10),
		marker.Predecessor.Operation, marker.Predecessor.Digest,
		strconv.FormatUint(marker.Successor.Revision, 10), marker.Successor.Operation,
		marker.Successor.Digest, marker.DenyDigest, marker.SplitDigest, marker.ApprovalDigest}
}

func encodeWindowsRelayV2BudgetMarker(marker windowsRelayV2BudgetMigrationMarker, key [32]byte) ([]byte, error) {
	if !marker.valid() || key == [32]byte{} {
		return nil, errWindowsRelayV2BudgetMarker
	}
	proof, err := windowsRelayHostFrameMAC(key, "pawtalk/windows/relay-v2-budget-migration-marker/v1", marker.fields())
	if err != nil {
		return nil, errWindowsRelayV2BudgetMarker
	}
	marker.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(marker)
	if err != nil || len(raw)+1 > windowsRelayMigrationMarkerLimit {
		return nil, errWindowsRelayV2BudgetMarker
	}
	return append(raw, '\n'), nil
}

func decodeWindowsRelayV2BudgetMarker(raw []byte, key [32]byte) (windowsRelayV2BudgetMigrationMarker, error) {
	var marker windowsRelayV2BudgetMigrationMarker
	if len(raw) < 2 || len(raw) > windowsRelayMigrationMarkerLimit || raw[len(raw)-1] != '\n' ||
		key == [32]byte{} || rejectDuplicateJSON(raw[:len(raw)-1]) != nil ||
		!windowsRelayMigrationExactObject(raw[:len(raw)-1], "schema", "project", "relayId",
			"generation", "imageSha256", "predecessor", "successor", "denyPolicyDigest",
			"splitDigest", "approvalDigest", "mac") {
		return marker, errWindowsRelayV2BudgetMarker
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw[:len(raw)-1], &fields)
	if !windowsRelayMigrationExactObject(fields["predecessor"], "revision", "operation", "digest") ||
		!windowsRelayMigrationExactObject(fields["successor"], "revision", "operation", "digest") ||
		json.Unmarshal(raw, &marker) != nil || !marker.valid() || !windowsRelayLaunchHex(marker.MAC, 64) {
		return windowsRelayV2BudgetMigrationMarker{}, errWindowsRelayV2BudgetMarker
	}
	encoded, err := json.Marshal(marker)
	if err != nil || !bytes.Equal(raw, append(encoded, '\n')) {
		return windowsRelayV2BudgetMigrationMarker{}, errWindowsRelayV2BudgetMarker
	}
	actual, _ := hex.DecodeString(marker.MAC)
	expected, err := windowsRelayHostFrameMAC(key, "pawtalk/windows/relay-v2-budget-migration-marker/v1", marker.fields())
	if err != nil || !hmac.Equal(actual, expected) {
		return windowsRelayV2BudgetMigrationMarker{}, errWindowsRelayV2BudgetMarker
	}
	return marker, nil
}

func readWindowsRelayV2BudgetMarkerHeld(lease *windowsRelayHostOperationLease,
	key [32]byte) (*windowsRelayV2BudgetMigrationMarker, error) {
	if lease == nil || lease.file == 0 {
		return nil, errWindowsRelayV2BudgetMarker
	}
	raw, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control,
		windowsRelayV2BudgetMarkerFile), windowsRelayMigrationMarkerLimit, windowsRelayFloorControlSecurity, true)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, errWindowsRelayV2BudgetMarker
	}
	marker, err := decodeWindowsRelayV2BudgetMarker(raw, key)
	if err != nil {
		return nil, errWindowsRelayV2BudgetMarker
	}
	return &marker, nil
}

func saveWindowsRelayV2BudgetMarkerHeld(lease *windowsRelayHostOperationLease,
	marker windowsRelayV2BudgetMigrationMarker, key [32]byte) error {
	if lease == nil || lease.file == 0 {
		return errWindowsRelayV2BudgetMarker
	}
	raw, err := encodeWindowsRelayV2BudgetMarker(marker, key)
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return errWindowsRelayV2BudgetMarker
	}
	path := filepath.Join(lease.control, windowsRelayV2BudgetMarkerFile)
	previous, readErr := readWindowsRelayPlanFileWithControlShare(path,
		windowsRelayMigrationMarkerLimit, windowsRelayFloorControlSecurity, true)
	if readErr == nil {
		if hmac.Equal(previous, raw) {
			return nil
		}
		return errWindowsRelayV2BudgetMarker
	}
	if !errors.Is(readErr, windows.ERROR_FILE_NOT_FOUND) {
		return errWindowsRelayV2BudgetMarker
	}
	temp := filepath.Join(lease.control, "."+windowsRelayV2BudgetMarkerFile+"-"+hex.EncodeToString(nonce[:])+".tmp")
	if writeWindowsRelayDenyPolicyTemporary(temp, raw) != nil {
		return errWindowsRelayV2BudgetMarker
	}
	defer os.Remove(temp)
	if windowsRelayCapacityFlushControl(lease) != nil ||
		windows.MoveFileEx(wide(temp), wide(path), windows.MOVEFILE_WRITE_THROUGH) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayV2BudgetMarker
	}
	actual, err := readWindowsRelayPlanFileWithControlShare(path,
		windowsRelayMigrationMarkerLimit, windowsRelayFloorControlSecurity, true)
	if err != nil || !hmac.Equal(actual, raw) {
		return errWindowsRelayV2BudgetMarker
	}
	return nil
}

func windowsRelayV2BudgetEvidenceInLineage(snapshot windowsRelayFloorSnapshot,
	marker windowsRelayV2BudgetMigrationMarker) bool {
	operation, err := windowsRelayV2BudgetHostOperation(marker, "advance")
	if err != nil {
		return false
	}
	command := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: marker.Project,
		RelayID: marker.RelayID, Generation: marker.Generation,
		Head:      windowsRelayMigrationFloorHead(marker.Predecessor),
		Successor: windowsRelayMigrationFloorHead(marker.Successor), TargetProtocol: 7}
	for index := 0; index+1 < len(snapshot.records); index++ {
		intent, applied := snapshot.records[index], snapshot.records[index+1]
		if intent.Phase != "INTENT" || intent.Operation != operation || intent.Command == nil ||
			*intent.Command != command || applied.Phase != "APPLIED" || applied.Operation != operation {
			continue
		}
		floor, err := relayfloor.Decode(intent.AfterRaw)
		if err == nil && floor.MinimumProtocol == 7 && floor.Project == marker.Project &&
			floor.Authority.RelayID == marker.RelayID &&
			floor.Authority.Generation == marker.Generation &&
			floor.Authority.Committed == command.Successor && floor.Authority.Pending == nil {
			return true
		}
	}
	return false
}
