//go:build windows

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

const windowsRelayV2BudgetApprovalFile = "relay-v2-budget-approval-v5.json"

// The v7 decision/issuer contract and installed SCM qualification are not yet
// accepted. Keep the whole transition closed; in particular, do not create a
// PREPARED Host state that could strand the current v1 Relay.
const windowsRelayV2BudgetFinalizeQualified = false

// Set only after a stopped, non-mutating physical broker verifier is wired
// into the installed launch path and qualified on Windows SCM.
const windowsRelayV2BudgetStartupQualified = false

func readWindowsRelayV2BudgetApprovalHeld(lease *windowsRelayHostOperationLease) ([]byte, error) {
	if lease == nil || lease.file == 0 {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	raw, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control,
		windowsRelayV2BudgetApprovalFile), 8192, windowsRelayFloorControlSecurity, true)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	return raw, nil
}

// Store the exact Host-signed selection before planning a Server successor.
// A retry cannot replace a choice made before a crash.
func retainWindowsRelayV2BudgetApprovalHeld(lease *windowsRelayHostOperationLease,
	raw []byte) error {
	if lease == nil || lease.file == 0 || len(raw) == 0 || len(raw) > 8192 {
		return errWindowsRelayV2BudgetPolicy
	}
	path := filepath.Join(lease.control, windowsRelayV2BudgetApprovalFile)
	previous, err := readWindowsRelayPlanFileWithControlShare(path, 8192,
		windowsRelayFloorControlSecurity, true)
	if err == nil {
		if hmac.Equal(previous, raw) {
			return nil
		}
		return errWindowsRelayV2BudgetPolicy
	}
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return errWindowsRelayV2BudgetPolicy
	}
	// This writer fsyncs the temporary bytes; the directory is flushed on
	// both sides of the write-through rename, as for the Host marker.
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return errWindowsRelayV2BudgetPolicy
	}
	temp := path + "." + hex.EncodeToString(nonce[:]) + ".tmp"
	if writeWindowsRelayDenyPolicyTemporary(temp, raw) != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	defer os.Remove(temp)
	if windowsRelayCapacityFlushControl(lease) != nil ||
		windows.MoveFileEx(wide(temp), wide(path), windows.MOVEFILE_WRITE_THROUGH) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	actual, err := readWindowsRelayPlanFileWithControlShare(path, 8192,
		windowsRelayFloorControlSecurity, true)
	if err != nil || !hmac.Equal(actual, raw) {
		return errWindowsRelayV2BudgetPolicy
	}
	return nil
}

func windowsRelayV2BudgetHostOperation(marker windowsRelayV2BudgetMigrationMarker, phase string) (string, error) {
	if !marker.valid() || (phase != "prepare" && phase != "advance") {
		return "", errWindowsRelayV2BudgetPolicy
	}
	frame, err := windowsRelayHostFrame("pawtalk/windows/relay-v2-budget-migration-operation/v1",
		append(marker.fields(), phase))
	if err != nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	digest := sha256.Sum256(frame)
	return hex.EncodeToString(digest[:16]), nil
}

func windowsRelayV2BudgetApplyHost(ctx context.Context, root string,
	lease *windowsRelayHostOperationLease, dir *windowsRelayFloorDirectory,
	snapshot windowsRelayFloorSnapshot, marker windowsRelayV2BudgetMigrationMarker,
	phase string, command relayfloor.Command, verifyStopped func() error) error {
	operation, err := windowsRelayV2BudgetHostOperation(marker, phase)
	if err != nil || ctx.Err() != nil || verifyStopped() != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	expected, err := windowsRelayMigrationExpectedRawHash(snapshot, operation, command)
	if err != nil || dir.applyHostLifecycleHeld(lease, root, operation, command, expected,
		func() (func(), error) {
			if ctx.Err() != nil || verifyStopped() != nil {
				return nil, errWindowsRelayV2BudgetPolicy
			}
			return func() {}, nil
		}) != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	return nil
}

func windowsRelayV2BudgetPolicyMarker(marker windowsRelayV2BudgetMigrationMarker) windowsRelayProtocolMigrationMarker {
	return windowsRelayProtocolMigrationMarker{Schema: 1, Kind: windowsRelaySuccessorPrekeyMigration,
		Project: marker.Project, RelayID: marker.RelayID, Generation: marker.Generation,
		ImageSHA256: marker.ImageSHA256, Predecessor: marker.Predecessor,
		Successor: marker.Successor, PolicyDigest: marker.DenyDigest}
}

// Internal stopped driver. It has no operator route or production activation.
// A caller must supply the independently verified current F6 capacity policy,
// selected physical budgets, and the scoped parked SCM capability. Once an
// intent exists, every retry uses its exact approval and successor. A failed
// broker step leaves Host PREPARED and cannot be bypassed by a SQL receipt.
func driveWindowsRelayV2BudgetMigrationHeld(ctx context.Context, root string,
	lease *windowsRelayHostOperationLease, dir *windowsRelayFloorDirectory,
	installed windowsRelayQualifiedInstalledPlan, scoped windowsRelayVerifiedLaunchPlan,
	pins *windowsRelayInstalledStartPins, verifyStopped func() error, owner *windows.SID,
	approvalRaw []byte, capacityKey [32]byte, active, selected map[string]any) (windowsRelayAuthorityHead, error) {
	var denied windowsRelayAuthorityHead
	if !windowsRelayV2BudgetFinalizeQualified || ctx == nil || ctx.Err() != nil ||
		lease == nil || lease.file == 0 || dir == nil || !dir.writable ||
		verifyStopped == nil || verifyStopped() != nil || owner == nil || !owner.IsValid() ||
		pins == nil || !installed.native || !strings.EqualFold(root, installed.root) ||
		!scoped.valid() || !strings.EqualFold(root, scoped.root) ||
		scoped.binding.Project != installed.binding.Project ||
		scoped.binding.RelayID != installed.binding.RelayID ||
		scoped.binding.Generation != installed.binding.Generation || capacityKey == [32]byte{} {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	hostKey, err := readWindowsRelayFloorHostKey(dir, root)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	defer clear(hostKey[:])
	snapshot, err := dir.readVerifiedSnapshot(hostKey)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	snapshotDigest := sha256.Sum256(snapshot.raw)
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil || floor.Schema != 2 || floor.MinimumProtocol != 6 && floor.MinimumProtocol != 7 ||
		hex.EncodeToString(snapshotDigest[:]) != installed.floorSHA256 ||
		floor.Project != installed.binding.Project || floor.Authority.RelayID != installed.binding.RelayID ||
		floor.Authority.Generation != installed.binding.Generation ||
		floor.Authority.Quarantined != nil || floor.Authority.Reset != nil ||
		floor.Authority.GenesisAvailable != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	policyDocument, err := readWindowsRelayDenyPolicyDocument(lease, floor.Project,
		floor.Authority.RelayID, floor.Authority.Generation)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	defer clear(policyDocument.key[:])
	rows, denyDigest, err := policyDocument.projectedRows(nil)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	marker, err := readWindowsRelayV2BudgetMarkerHeld(lease, hostKey)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	prior := windowsRelayMigrationAuthorityHead(floor.Authority.Committed)
	if marker != nil {
		prior = marker.Predecessor
	}
	if len(approvalRaw) == 0 {
		approvalRaw, err = readWindowsRelayV2BudgetApprovalHeld(lease)
		if err != nil {
			return denied, errWindowsRelayV2BudgetPolicy
		}
	}
	approved, err := verifyWindowsRelayV2BudgetApproval(approvalRaw,
		floor.Authority.RelayID, floor.Authority.Generation, prior, capacityKey)
	if err != nil || retainWindowsRelayV2BudgetApprovalHeld(lease, approvalRaw) != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	split, ok := approved["policy"].(map[string]any)
	if !ok {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	envelope, err := windowsRelayV2RetainedEnvelope(active, selected, split)
	if err != nil || approved["splitDigest"] != markerSplitDigest(approved, floor.Authority.RelayID,
		floor.Authority.Generation) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	if marker == nil {
		if floor.MinimumProtocol != 6 || floor.Authority.Pending != nil ||
			snapshot.state != windowsRelayFloorClean || policyDocument.state["pending"] != nil ||
			!windowsRelayMigrationPolicyMatches(policyDocument.state["head"], prior) {
			return denied, errWindowsRelayV2BudgetPolicy
		}
		operation := windowsRelayCapacityRecordString(approved, "operationID")
		successor, err := runWindowsRelayStoppedV2BudgetWorker(ctx, installed, pins,
			verifyStopped, false, prior, nil, operation, split)
		if err != nil || verifyStopped() != nil || ctx.Err() != nil {
			return denied, errWindowsRelayV2BudgetPolicy
		}
		candidate := windowsRelayV2BudgetMigrationMarker{Schema: 1, Project: floor.Project,
			RelayID: floor.Authority.RelayID, Generation: floor.Authority.Generation,
			ImageSHA256: hex.EncodeToString(installed.imageSHA256[:]),
			Predecessor: prior, Successor: successor, DenyDigest: denyDigest,
			SplitDigest:    windowsRelayCapacityRecordString(approved, "splitDigest"),
			ApprovalDigest: windowsRelayCapacityRecordString(approved, "approvalDigest")}
		if successor.Operation != operation || !candidate.valid() ||
			saveWindowsRelayV2BudgetMarkerHeld(lease, candidate, hostKey) != nil {
			return denied, errWindowsRelayV2BudgetPolicy
		}
		marker = &candidate
	}
	if marker.Project != floor.Project || marker.RelayID != floor.Authority.RelayID ||
		marker.Generation != floor.Authority.Generation ||
		marker.ImageSHA256 != hex.EncodeToString(installed.imageSHA256[:]) ||
		marker.DenyDigest != denyDigest || marker.SplitDigest != approved["splitDigest"] ||
		marker.ApprovalDigest != approved["approvalDigest"] ||
		marker.Successor.Operation != approved["operationID"] || verifyStopped() != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	legacyMarker := windowsRelayV2BudgetPolicyMarker(*marker)
	before := windowsRelayMigrationFloorHead(marker.Predecessor)
	after := windowsRelayMigrationFloorHead(marker.Successor)
	if floor.MinimumProtocol == 7 {
		checkpoint, err := readWindowsRelayV2BrokerCheckpointHeld(lease, hostKey)
		if err != nil || checkpoint == nil ||
			!windowsRelayV2BrokerCheckpointMatchesMarker(*checkpoint, *marker) ||
			checkpoint.MaxEnvelope != envelope {
			return denied, errWindowsRelayV2BudgetPolicy
		}
		if floor.Authority.Committed != after || floor.Authority.Pending != nil {
			return denied, errWindowsRelayV2BudgetPolicy
		}
		if snapshot.state != windowsRelayFloorClean {
			advance := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: floor.Project,
				RelayID: marker.RelayID, Generation: marker.Generation, Head: before,
				Successor: after, TargetProtocol: 7}
			if windowsRelayV2BudgetApplyHost(ctx, root, lease, dir, snapshot, *marker,
				"advance", advance, verifyStopped) != nil {
				return denied, errWindowsRelayV2BudgetPolicy
			}
		}
		if verifyStopped() != nil || ctx.Err() != nil ||
			runWindowsRelayStoppedMigrationVerifyHead(ctx, installed, pins, verifyStopped,
				windowsRelayV2BudgetMigration, marker.Successor) != nil ||
			!windowsRelayMigrationPolicyReconcile(lease, &policyDocument, rows, legacyMarker, owner) {
			return denied, errWindowsRelayV2BudgetPolicy
		}
		return marker.Successor, nil
	}
	if floor.Authority.Committed != before ||
		(floor.Authority.Pending != nil && *floor.Authority.Pending != after) ||
		!windowsRelayMigrationPolicyPrepare(lease, &policyDocument, legacyMarker, owner) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	prepare := relayfloor.Command{Kind: relayfloor.Prepare, Project: floor.Project,
		RelayID: marker.RelayID, Generation: marker.Generation, Head: before, Successor: after}
	if floor.Authority.Pending == nil || snapshot.state != windowsRelayFloorClean {
		if windowsRelayV2BudgetApplyHost(ctx, root, lease, dir, snapshot, *marker,
			"prepare", prepare, verifyStopped) != nil {
			return denied, errWindowsRelayV2BudgetPolicy
		}
	}
	snapshot, err = dir.readVerifiedSnapshot(hostKey)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	floor, err = relayfloor.Decode(snapshot.raw)
	if err != nil || floor.MinimumProtocol != 6 || floor.Authority.Committed != before ||
		floor.Authority.Pending == nil || *floor.Authority.Pending != after || verifyStopped() != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	committed, err := runWindowsRelayStoppedV2BudgetWorker(ctx, installed, pins,
		verifyStopped, true, marker.Predecessor, &marker.Successor,
		marker.Successor.Operation, split)
	if err != nil || committed != marker.Successor {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	var receiptDigest string
	if runWindowsRelayStoppedV2BudgetBrokerWorker(ctx, scoped, pins, verifyStopped,
		marker.Predecessor, marker.Successor, marker.Successor.Operation, split, envelope,
		&receiptDigest) != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	physicalDigest, err := windowsRelayV2PhysicalConfigDigest(marker.SplitDigest, envelope)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	checkpoint := windowsRelayV2BrokerCheckpoint{Schema: 1, Project: marker.Project,
		RelayID: marker.RelayID, Generation: marker.Generation,
		ImageSHA256: marker.ImageSHA256, Predecessor: marker.Predecessor,
		Successor: marker.Successor, SplitDigest: marker.SplitDigest,
		ApprovalDigest: marker.ApprovalDigest, MaxEnvelope: envelope,
		PhysicalDigest: physicalDigest, ReceiptSHA256: receiptDigest}
	if retainWindowsRelayV2BrokerCheckpointHeld(lease, checkpoint, hostKey) != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	// A physical receipt must precede this protocol floor change. No other
	// code path may treat a SQL commit as proof of the two broker streams.
	advance := relayfloor.Command{Kind: relayfloor.AdvanceProtocol, Project: floor.Project,
		RelayID: marker.RelayID, Generation: marker.Generation, Head: before,
		Successor: after, TargetProtocol: 7}
	if windowsRelayV2BudgetApplyHost(ctx, root, lease, dir, snapshot, *marker,
		"advance", advance, verifyStopped) != nil ||
		runWindowsRelayStoppedMigrationVerifyHead(ctx, installed, pins, verifyStopped,
			windowsRelayV2BudgetMigration, marker.Successor) != nil ||
		!windowsRelayMigrationPolicyReconcile(lease, &policyDocument, rows, legacyMarker, owner) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	return marker.Successor, nil
}

func markerSplitDigest(approval map[string]any, relayID, generation string) string {
	policy, ok := approval["policy"].(map[string]any)
	if !ok {
		return ""
	}
	digest, _ := windowsRelayV2BudgetSplitDigest(relayID, generation, policy)
	return digest
}
