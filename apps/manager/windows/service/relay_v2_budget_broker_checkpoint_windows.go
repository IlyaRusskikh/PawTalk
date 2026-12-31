//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

const windowsRelayV2BrokerCheckpointFile = "relay-v2-broker-checkpoint-v1.json"

// It covers exact approved configuration, not ciphertext occupancy. Runtime
// observations must compare the same digest, never an old payload snapshot.
func windowsRelayV2PhysicalConfigDigest(splitDigest, maxEnvelopeBytes string) (string, error) {
	if !windowsRelayLaunchHex(splitDigest, 64) {
		return "", errWindowsRelayV2BudgetPolicy
	}
	if _, ok := windowsRelayV2PositiveDecimal(maxEnvelopeBytes); !ok {
		return "", errWindowsRelayV2BudgetPolicy
	}
	frame := strings.Join([]string{"pawtalk-relay-v2-physical-config-v1", splitDigest,
		maxEnvelopeBytes}, "\x00")
	digest := sha256.Sum256([]byte(frame))
	return hex.EncodeToString(digest[:]), nil
}

type windowsRelayV2BrokerCheckpoint struct {
	Schema         int                       `json:"schema"`
	Project        string                    `json:"project"`
	RelayID        string                    `json:"relayId"`
	Generation     string                    `json:"generation"`
	ImageSHA256    string                    `json:"imageSha256"`
	Predecessor    windowsRelayAuthorityHead `json:"predecessor"`
	Successor      windowsRelayAuthorityHead `json:"successor"`
	SplitDigest    string                    `json:"splitDigest"`
	ApprovalDigest string                    `json:"approvalDigest"`
	MaxEnvelope    string                    `json:"maxEnvelopeBytes"`
	PhysicalDigest string                    `json:"physicalDigest"`
	ReceiptSHA256  string                    `json:"receiptSha256"`
	MAC            string                    `json:"mac"`
}

func windowsRelayV2BrokerCheckpointMatchesMarker(checkpoint windowsRelayV2BrokerCheckpoint,
	marker windowsRelayV2BudgetMigrationMarker) bool {
	return checkpoint.valid() && marker.valid() && checkpoint.Project == marker.Project &&
		checkpoint.RelayID == marker.RelayID && checkpoint.Generation == marker.Generation &&
		checkpoint.ImageSHA256 == marker.ImageSHA256 &&
		checkpoint.Predecessor == marker.Predecessor && checkpoint.Successor == marker.Successor &&
		checkpoint.SplitDigest == marker.SplitDigest && checkpoint.ApprovalDigest == marker.ApprovalDigest
}

func (checkpoint windowsRelayV2BrokerCheckpoint) valid() bool {
	physical, err := windowsRelayV2PhysicalConfigDigest(checkpoint.SplitDigest, checkpoint.MaxEnvelope)
	return err == nil && checkpoint.Schema == 1 &&
		windowsRelayFloorProject.MatchString(checkpoint.Project) &&
		windowsRelayLaunchHex(checkpoint.RelayID, 64) &&
		windowsRelayLaunchHex(checkpoint.Generation, 64) &&
		windowsRelayLaunchHex(checkpoint.ImageSHA256, 64) &&
		checkpoint.Predecessor.valid() && checkpoint.Successor.valid() &&
		checkpoint.Predecessor.Revision < 1<<53-1 &&
		checkpoint.Successor.Revision == checkpoint.Predecessor.Revision+1 &&
		checkpoint.Successor.Operation != checkpoint.Predecessor.Operation &&
		windowsRelayLaunchHex(checkpoint.ApprovalDigest, 64) &&
		windowsRelayLaunchHex(checkpoint.ReceiptSHA256, 64) &&
		checkpoint.PhysicalDigest == physical
}

func (checkpoint windowsRelayV2BrokerCheckpoint) fields() []string {
	return []string{strconv.Itoa(checkpoint.Schema), checkpoint.Project, checkpoint.RelayID,
		checkpoint.Generation, checkpoint.ImageSHA256,
		strconv.FormatUint(checkpoint.Predecessor.Revision, 10),
		checkpoint.Predecessor.Operation, checkpoint.Predecessor.Digest,
		strconv.FormatUint(checkpoint.Successor.Revision, 10),
		checkpoint.Successor.Operation, checkpoint.Successor.Digest,
		checkpoint.SplitDigest, checkpoint.ApprovalDigest, checkpoint.MaxEnvelope,
		checkpoint.PhysicalDigest, checkpoint.ReceiptSHA256}
}

func encodeWindowsRelayV2BrokerCheckpoint(checkpoint windowsRelayV2BrokerCheckpoint,
	key [32]byte) ([]byte, error) {
	if !checkpoint.valid() || key == [32]byte{} {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	proof, err := windowsRelayHostFrameMAC(key, "pawtalk/windows/relay-v2-broker-checkpoint/v1",
		checkpoint.fields())
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	checkpoint.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(checkpoint)
	if err != nil || len(raw)+1 > windowsRelayMigrationMarkerLimit {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return append(raw, '\n'), nil
}

func decodeWindowsRelayV2BrokerCheckpoint(raw []byte,
	key [32]byte) (windowsRelayV2BrokerCheckpoint, error) {
	var checkpoint windowsRelayV2BrokerCheckpoint
	if len(raw) < 2 || len(raw) > windowsRelayMigrationMarkerLimit || raw[len(raw)-1] != '\n' ||
		key == [32]byte{} || rejectDuplicateJSON(raw[:len(raw)-1]) != nil ||
		!windowsRelayMigrationExactObject(raw[:len(raw)-1], "schema", "project", "relayId",
			"generation", "imageSha256", "predecessor", "successor", "splitDigest",
			"approvalDigest", "maxEnvelopeBytes", "physicalDigest", "receiptSha256", "mac") {
		return checkpoint, errWindowsRelayV2BudgetPolicy
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw[:len(raw)-1], &fields)
	if !windowsRelayMigrationExactObject(fields["predecessor"], "revision", "operation", "digest") ||
		!windowsRelayMigrationExactObject(fields["successor"], "revision", "operation", "digest") ||
		json.Unmarshal(raw, &checkpoint) != nil || !checkpoint.valid() ||
		!windowsRelayLaunchHex(checkpoint.MAC, 64) {
		return windowsRelayV2BrokerCheckpoint{}, errWindowsRelayV2BudgetPolicy
	}
	canonical, err := json.Marshal(checkpoint)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return windowsRelayV2BrokerCheckpoint{}, errWindowsRelayV2BudgetPolicy
	}
	actual, _ := hex.DecodeString(checkpoint.MAC)
	expected, err := windowsRelayHostFrameMAC(key, "pawtalk/windows/relay-v2-broker-checkpoint/v1",
		checkpoint.fields())
	if err != nil || !hmac.Equal(actual, expected) {
		return windowsRelayV2BrokerCheckpoint{}, errWindowsRelayV2BudgetPolicy
	}
	return checkpoint, nil
}

func readWindowsRelayV2BrokerCheckpointHeld(lease *windowsRelayHostOperationLease,
	key [32]byte) (*windowsRelayV2BrokerCheckpoint, error) {
	if lease == nil || lease.file == 0 {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	raw, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control,
		windowsRelayV2BrokerCheckpointFile), windowsRelayMigrationMarkerLimit,
		windowsRelayFloorControlSecurity, true)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	checkpoint, err := decodeWindowsRelayV2BrokerCheckpoint(raw, key)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return &checkpoint, nil
}

func sameWindowsRelayV2BrokerCheckpointScope(a, b windowsRelayV2BrokerCheckpoint) bool {
	a.ReceiptSHA256, b.ReceiptSHA256 = "", ""
	a.MAC, b.MAC = "", ""
	return a == b
}

// A retry rechecks the physical broker and accepts a new receipt, but it does
// not rewrite the first retained Host checkpoint.
func retainWindowsRelayV2BrokerCheckpointHeld(lease *windowsRelayHostOperationLease,
	checkpoint windowsRelayV2BrokerCheckpoint, key [32]byte) error {
	if lease == nil || lease.file == 0 || !checkpoint.valid() {
		return errWindowsRelayV2BudgetPolicy
	}
	previous, err := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	if previous != nil {
		if sameWindowsRelayV2BrokerCheckpointScope(*previous, checkpoint) {
			return nil
		}
		return errWindowsRelayV2BudgetPolicy
	}
	raw, err := encodeWindowsRelayV2BrokerCheckpoint(checkpoint, key)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return errWindowsRelayV2BudgetPolicy
	}
	path := filepath.Join(lease.control, windowsRelayV2BrokerCheckpointFile)
	temp := filepath.Join(lease.control, "."+windowsRelayV2BrokerCheckpointFile+"-"+
		hex.EncodeToString(nonce[:])+".tmp")
	if writeWindowsRelayDenyPolicyTemporary(temp, raw) != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	defer os.Remove(temp)
	if windowsRelayCapacityFlushControl(lease) != nil ||
		windows.MoveFileEx(wide(temp), wide(path), windows.MOVEFILE_WRITE_THROUGH) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	actual, err := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
	if err != nil || actual == nil || *actual != checkpointWithMAC(checkpoint, key) {
		return errWindowsRelayV2BudgetPolicy
	}
	return nil
}

func checkpointWithMAC(checkpoint windowsRelayV2BrokerCheckpoint, key [32]byte) windowsRelayV2BrokerCheckpoint {
	proof, _ := windowsRelayHostFrameMAC(key, "pawtalk/windows/relay-v2-broker-checkpoint/v1",
		checkpoint.fields())
	checkpoint.MAC = hex.EncodeToString(proof)
	return checkpoint
}
