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

	"pawtalk/manager-host/relayfloor"

	"golang.org/x/sys/windows"
)

var errWindowsRelayProtocolMigrationMarker = errors.New("Windows Relay protocol migration intent was rejected")

const windowsRelayMigrationMarkerLimit = 4096

type windowsRelayProtocolMigrationMarker struct {
	Schema       int                                  `json:"schema"`
	Kind         windowsRelayMigrationKind            `json:"kind"`
	Project      string                               `json:"project"`
	RelayID      string                               `json:"relayId"`
	Generation   string                               `json:"generation"`
	ImageSHA256  string                               `json:"imageSha256"`
	Predecessor  windowsRelayAuthorityHead            `json:"predecessor"`
	Successor    windowsRelayAuthorityHead            `json:"successor"`
	PolicyDigest string                               `json:"policyDigest"`
	F7Budget     *windowsFriendDecisionF7BudgetPolicy `json:"f7Budget,omitempty"`
	MAC          string                               `json:"mac"`
}

func windowsRelayProtocolMarkerFilename(kind windowsRelayMigrationKind) (string, bool) {
	switch kind {
	case windowsRelayPreacceptMigration:
		return "relay-preaccept-migration-v1.json", true
	case windowsRelayDecisionMigration:
		return "relay-decision-migration-v1.json", true
	case windowsRelaySuccessorPrekeyMigration:
		return "relay-successor-prekey-migration-v1.json", true
	case windowsRelayF7LeaseMarkerMigration:
		return "relay-f7-lease-marker-migration-v1.json", true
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
		windowsRelayLaunchHex(marker.PolicyDigest, 64) &&
		((marker.Kind == windowsRelayF7LeaseMarkerMigration && marker.F7Budget != nil && marker.F7Budget.valid()) ||
			(marker.Kind != windowsRelayF7LeaseMarkerMigration && marker.F7Budget == nil))
}

func (marker windowsRelayProtocolMigrationMarker) fields() []string {
	fields := []string{"1", string(marker.Kind), marker.Project, marker.RelayID, marker.Generation,
		marker.ImageSHA256, strconv.FormatUint(marker.Predecessor.Revision, 10),
		marker.Predecessor.Operation, marker.Predecessor.Digest,
		strconv.FormatUint(marker.Successor.Revision, 10), marker.Successor.Operation,
		marker.Successor.Digest, marker.PolicyDigest}
	if marker.F7Budget != nil {
		fields = append(fields, marker.F7Budget.fields()...)
	}
	return fields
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
		!windowsRelayMigrationMarkerExactFields(raw[:len(raw)-1]) {
		return marker, errWindowsRelayProtocolMigrationMarker
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw[:len(raw)-1], &fields)
	if !windowsRelayMigrationExactObject(fields["predecessor"], "revision", "operation", "digest") ||
		!windowsRelayMigrationExactObject(fields["successor"], "revision", "operation", "digest") ||
		(len(fields["f7Budget"]) != 0 && !windowsRelayMigrationExactObject(fields["f7Budget"],
			"maxAudienceCount", "maxEventsPerCapability", "maxEnvelopeBytes", "maxCapabilityLifetimeMs")) ||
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

func windowsRelayMigrationMarkerExactFields(raw []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	if _, f7 := fields["f7Budget"]; f7 {
		return windowsRelayMigrationExactObject(raw, "schema", "kind", "project", "relayId",
			"generation", "imageSha256", "predecessor", "successor", "policyDigest", "f7Budget", "mac")
	}
	return windowsRelayMigrationExactObject(raw, "schema", "kind", "project", "relayId",
		"generation", "imageSha256", "predecessor", "successor", "policyDigest", "mac")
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

func windowsRelayMigrationEvidenceInLineage(snapshot windowsRelayFloorSnapshot,
	marker windowsRelayProtocolMigrationMarker) bool {
	_, target, known := windowsRelayMigrationTarget(marker.Kind)
	operation, err := windowsRelayMigrationHostOperation(marker, "advance")
	if !known || err != nil {
		return false
	}
	command := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: marker.Project,
		RelayID: marker.RelayID, Generation: marker.Generation,
		Head:      windowsRelayMigrationFloorHead(marker.Predecessor),
		Successor: windowsRelayMigrationFloorHead(marker.Successor), TargetProtocol: target}
	for index := 0; index+1 < len(snapshot.records); index++ {
		intent, applied := snapshot.records[index], snapshot.records[index+1]
		if intent.Phase != "INTENT" || intent.Operation != operation || intent.Command == nil ||
			*intent.Command != command || applied.Phase != "APPLIED" || applied.Operation != operation {
			continue
		}
		floor, err := relayfloor.Decode(intent.AfterRaw)
		if err == nil && floor.MinimumProtocol == target && floor.Project == marker.Project &&
			floor.Authority.RelayID == marker.RelayID && floor.Authority.Generation == marker.Generation &&
			floor.Authority.Committed == command.Successor && floor.Authority.Pending == nil {
			return true
		}
	}
	return false
}

func windowsRelayMigrationEvidenceRequirement(protocol int,
	kind windowsRelayMigrationKind) (bool, bool) {
	_, target, known := windowsRelayMigrationTarget(kind)
	return protocol >= target, known && protocol >= 1 && protocol <= 8
}

// The retained intent is a negative startup fence until its exact Host
// ADVANCE exists in authenticated lineage. Later authority changes may move
// the current head; they do not erase the migration proof.
func verifyWindowsRelayProtocolMigrationEvidenceHeld(lease *windowsRelayHostOperationLease,
	dir *windowsRelayFloorDirectory, selectedRoot string,
	snapshot windowsRelayFloorSnapshot, floor relayfloor.Floor) error {
	return verifyWindowsRelayProtocolMigrationEvidenceForTransitionHeld(lease, dir, selectedRoot,
		snapshot, floor, false)
}

// A retained F7 intent is a startup fence on protocol 7. During an explicitly
// stopped migration only, verify every predecessor proof while allowing that
// one pending marker to exist for crash replay.
func verifyWindowsRelayProtocolMigrationEvidenceForTransitionHeld(lease *windowsRelayHostOperationLease,
	dir *windowsRelayFloorDirectory, selectedRoot string,
	snapshot windowsRelayFloorSnapshot, floor relayfloor.Floor, allowPendingF7 bool) error {
	if lease == nil || dir == nil || snapshot.state != windowsRelayFloorClean ||
		floor.MinimumProtocol < 1 || floor.MinimumProtocol > 8 {
		return errWindowsRelayProtocolMigrationMarker
	}
	key, err := readWindowsRelayFloorHostKey(dir, selectedRoot)
	if err != nil {
		return errWindowsRelayProtocolMigrationMarker
	}
	defer clear(key[:])
	for _, kind := range []windowsRelayMigrationKind{windowsRelayPreacceptMigration, windowsRelayDecisionMigration, windowsRelaySuccessorPrekeyMigration, windowsRelayF7LeaseMarkerMigration} {
		marker, err := readWindowsRelayProtocolMigrationMarkerHeld(lease, kind, key)
		if err != nil {
			return errWindowsRelayProtocolMigrationMarker
		}
		required, valid := windowsRelayMigrationEvidenceRequirement(floor.MinimumProtocol, kind)
		if !valid {
			return errWindowsRelayProtocolMigrationMarker
		}
		if required {
			if marker == nil || marker.Project != floor.Project ||
				marker.RelayID != floor.Authority.RelayID ||
				marker.Generation != floor.Authority.Generation ||
				!windowsRelayMigrationEvidenceInLineage(snapshot, *marker) {
				return errWindowsRelayProtocolMigrationMarker
			}
		} else if marker != nil && !(allowPendingF7 && kind == windowsRelayF7LeaseMarkerMigration &&
			floor.MinimumProtocol == 7 && marker.Project == floor.Project &&
			marker.RelayID == floor.Authority.RelayID && marker.Generation == floor.Authority.Generation) {
			return errWindowsRelayProtocolMigrationMarker
		}
	}
	v2, err := readWindowsRelayV2BudgetMarkerHeld(lease, key)
	if err != nil {
		return errWindowsRelayProtocolMigrationMarker
	}
	if floor.MinimumProtocol >= 7 {
		checkpoint, checkpointErr := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
		if checkpointErr != nil || !windowsRelayV2BudgetCurrentGenerationEvidence(snapshot, floor, v2, checkpoint) {
			return errWindowsRelayProtocolMigrationMarker
		}
	} else if v2 != nil {
		return errWindowsRelayProtocolMigrationMarker
	}
	return nil
}

// Old-generation migration records are retained only as history after reset.
// Until a separate authenticated baseline exists for the new generation, a
// protocol-7 Relay cannot use them as current startup evidence.
func windowsRelayV2BudgetCurrentGenerationEvidence(snapshot windowsRelayFloorSnapshot,
	floor relayfloor.Floor, marker *windowsRelayV2BudgetMigrationMarker,
	checkpoint *windowsRelayV2BrokerCheckpoint) bool {
	return marker != nil && checkpoint != nil && marker.Project == floor.Project &&
		marker.RelayID == floor.Authority.RelayID &&
		marker.Generation == floor.Authority.Generation &&
		windowsRelayV2BudgetEvidenceInLineage(snapshot, *marker) &&
		windowsRelayV2BrokerCheckpointMatchesMarker(*checkpoint, *marker)
}
