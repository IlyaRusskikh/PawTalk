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
)

var errWindowsRelayProtocolMigrationMarker = errors.New("Windows Relay protocol migration intent was rejected")

const windowsRelayMigrationMarkerLimit = 4096

type windowsRelayProtocolMigrationMarker struct {
	Schema       int                       `json:"schema"`
	Kind         windowsRelayMigrationKind `json:"kind"`
	Project      string                    `json:"project"`
	RelayID      string                    `json:"relayId"`
	Generation   string                    `json:"generation"`
	ImageSHA256  string                    `json:"imageSha256"`
	Predecessor  windowsRelayAuthorityHead `json:"predecessor"`
	Successor    windowsRelayAuthorityHead `json:"successor"`
	PolicyDigest string                    `json:"policyDigest"`
	MAC          string                    `json:"mac"`
}

func windowsRelayProtocolMarkerFilename(kind windowsRelayMigrationKind) (string, bool) {
	switch kind {
	case windowsRelayPreacceptMigration:
		return "relay-preaccept-migration-v1.json", true
	case windowsRelayDecisionMigration:
		return "relay-decision-migration-v1.json", true
	default:
		return "", false
	}
}

func (marker windowsRelayProtocolMigrationMarker) valid() bool {
	_, known := windowsRelayProtocolMarkerFilename(marker.Kind)
	return known && marker.Schema == 1 && windowsRelayFloorProject.MatchString(marker.Project) &&
		windowsRelayLaunchHex(marker.RelayID, 64) && windowsRelayLaunchHex(marker.Generation, 64) &&
		windowsRelayLaunchHex(marker.ImageSHA256, 64) && marker.Predecessor.valid() &&
		marker.Successor.valid() && marker.Predecessor.Revision < 1<<53-1 &&
		marker.Successor.Revision == marker.Predecessor.Revision+1 &&
		marker.Successor.Operation != marker.Predecessor.Operation &&
		windowsRelayLaunchHex(marker.PolicyDigest, 64)
}

func (marker windowsRelayProtocolMigrationMarker) fields() []string {
	return []string{"1", string(marker.Kind), marker.Project, marker.RelayID, marker.Generation,
		marker.ImageSHA256, strconv.FormatUint(marker.Predecessor.Revision, 10),
		marker.Predecessor.Operation, marker.Predecessor.Digest,
		strconv.FormatUint(marker.Successor.Revision, 10), marker.Successor.Operation,
		marker.Successor.Digest, marker.PolicyDigest}
}

func encodeWindowsRelayProtocolMigrationMarker(marker windowsRelayProtocolMigrationMarker, key [32]byte) ([]byte, error) {
	if !marker.valid() || key == [32]byte{} {
		return nil, errWindowsRelayProtocolMigrationMarker
	}
	proof, err := windowsRelayHostFrameMAC(key, "pawtalk/windows/relay-protocol-migration-marker/v1", marker.fields())
	if err != nil {
		return nil, errWindowsRelayProtocolMigrationMarker
	}
	marker.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(marker)
	if err != nil || len(raw)+1 > windowsRelayMigrationMarkerLimit {
		return nil, errWindowsRelayProtocolMigrationMarker
	}
	return append(raw, '\n'), nil
}

func decodeWindowsRelayProtocolMigrationMarker(raw []byte, key [32]byte) (windowsRelayProtocolMigrationMarker, error) {
	var marker windowsRelayProtocolMigrationMarker
	if len(raw) < 2 || len(raw) > windowsRelayMigrationMarkerLimit || raw[len(raw)-1] != '\n' ||
		key == [32]byte{} || rejectDuplicateJSON(raw[:len(raw)-1]) != nil ||
		!windowsRelayMigrationExactObject(raw[:len(raw)-1], "schema", "kind", "project", "relayId",
			"generation", "imageSha256", "predecessor", "successor", "policyDigest", "mac") {
		return marker, errWindowsRelayProtocolMigrationMarker
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw[:len(raw)-1], &fields)
	if !windowsRelayMigrationExactObject(fields["predecessor"], "revision", "operation", "digest") ||
		!windowsRelayMigrationExactObject(fields["successor"], "revision", "operation", "digest") ||
		json.Unmarshal(raw, &marker) != nil || !marker.valid() || !windowsRelayLaunchHex(marker.MAC, 64) {
		return windowsRelayProtocolMigrationMarker{}, errWindowsRelayProtocolMigrationMarker
	}
	encoded, err := json.Marshal(marker)
	if err != nil || !bytes.Equal(raw, append(encoded, '\n')) {
		return windowsRelayProtocolMigrationMarker{}, errWindowsRelayProtocolMigrationMarker
	}
	proof, _ := hex.DecodeString(marker.MAC)
	want, err := windowsRelayHostFrameMAC(key, "pawtalk/windows/relay-protocol-migration-marker/v1", marker.fields())
	if err != nil || !hmac.Equal(proof, want) {
		return windowsRelayProtocolMigrationMarker{}, errWindowsRelayProtocolMigrationMarker
	}
	return marker, nil
}

func readWindowsRelayProtocolMigrationMarkerHeld(lease *windowsRelayHostOperationLease,
	kind windowsRelayMigrationKind, key [32]byte) (*windowsRelayProtocolMigrationMarker, error) {
	filename, ok := windowsRelayProtocolMarkerFilename(kind)
	if !ok || lease == nil || lease.file == 0 {
		return nil, errWindowsRelayProtocolMigrationMarker
	}
	path := filepath.Join(lease.control, filename)
	raw, err := readWindowsRelayPlanFileWithControlShare(path,
		windowsRelayMigrationMarkerLimit, windowsRelayFloorControlSecurity, true)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, errWindowsRelayProtocolMigrationMarker
	}
	marker, err := decodeWindowsRelayProtocolMigrationMarker(raw, key)
	if err != nil || marker.Kind != kind {
		return nil, errWindowsRelayProtocolMigrationMarker
	}
	return &marker, nil
}

func saveWindowsRelayProtocolMigrationMarkerHeld(lease *windowsRelayHostOperationLease,
	marker windowsRelayProtocolMigrationMarker, key [32]byte) error {
	filename, ok := windowsRelayProtocolMarkerFilename(marker.Kind)
	if !ok || lease == nil || lease.file == 0 {
		return errWindowsRelayProtocolMigrationMarker
	}
	raw, err := encodeWindowsRelayProtocolMigrationMarker(marker, key)
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return errWindowsRelayProtocolMigrationMarker
	}
	path := filepath.Join(lease.control, filename)
	previous, readErr := readWindowsRelayPlanFileWithControlShare(path,
		windowsRelayMigrationMarkerLimit, windowsRelayFloorControlSecurity, true)
	if readErr == nil {
		if hmac.Equal(previous, raw) {
			return nil // exact retry, without rewriting the durable intent
		}
		return errWindowsRelayProtocolMigrationMarker
	}
	if !errors.Is(readErr, windows.ERROR_FILE_NOT_FOUND) {
		return errWindowsRelayProtocolMigrationMarker
	}
	temp := filepath.Join(lease.control, "."+filename+"-"+hex.EncodeToString(nonce[:])+".tmp")
	if writeWindowsRelayDenyPolicyTemporary(temp, raw) != nil {
		return errWindowsRelayProtocolMigrationMarker
	}
	defer os.Remove(temp)
	if windowsRelayCapacityFlushControl(lease) != nil ||
		windows.MoveFileEx(wide(temp), wide(path), windows.MOVEFILE_WRITE_THROUGH) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayProtocolMigrationMarker
	}
	actual, err := readWindowsRelayPlanFileWithControlShare(path,
		windowsRelayMigrationMarkerLimit, windowsRelayFloorControlSecurity, true)
	if err != nil || !hmac.Equal(actual, raw) {
		return errWindowsRelayProtocolMigrationMarker
	}
	return nil
}
