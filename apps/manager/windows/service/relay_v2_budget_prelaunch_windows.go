//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

type windowsRelayV2PrelaunchEvidence struct {
	head             windowsRelayAuthorityHead
	policy           map[string]any
	maxEnvelopeBytes string
	physicalDigest   string
	checkpointDigest string
	splitDigest      string
	approvalDigest   string
}

// This only reads a CLEAN7 Host state under its operation lock. It does not
// authorize launch: a stopped physical observation and a second read are still
// required before a live generation lease may be acquired.
func readWindowsRelayV2PrelaunchEvidenceHeld(lease *windowsRelayHostOperationLease,
	dir *windowsRelayFloorDirectory, root string, installed windowsRelayQualifiedInstalledPlan,
	capacityKey [32]byte) (windowsRelayV2PrelaunchEvidence, error) {
	var denied windowsRelayV2PrelaunchEvidence
	if lease == nil || lease.file == 0 || dir == nil || capacityKey == [32]byte{} ||
		!installed.native || !strings.EqualFold(root, installed.root) || installed.genesis != "" {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	floor, decodeErr := relayfloor.Decode(snapshot.raw)
	hash := sha256.Sum256(snapshot.raw)
	if err != nil || decodeErr != nil || snapshot.state != windowsRelayFloorClean ||
		floor.Schema != 2 || floor.MinimumProtocol != 7 || floor.Authority.Pending != nil ||
		floor.Authority.Quarantined != nil || floor.Authority.Reset != nil ||
		floor.Authority.GenesisAvailable != nil || floor.Project != installed.binding.Project ||
		floor.Authority.RelayID != installed.binding.RelayID ||
		floor.Authority.Generation != installed.binding.Generation ||
		hex.EncodeToString(hash[:]) != installed.floorSHA256 ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, root, snapshot, floor) != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	key, err := readWindowsRelayFloorHostKey(dir, root)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	defer clear(key[:])
	marker, markerErr := readWindowsRelayV2BudgetMarkerHeld(lease, key)
	checkpoint, checkpointErr := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
	if markerErr != nil || marker == nil || checkpointErr != nil || checkpoint == nil ||
		!windowsRelayV2BudgetCurrentGenerationEvidence(snapshot, floor, marker, checkpoint) ||
		checkpoint.ImageSHA256 != hex.EncodeToString(installed.imageSHA256[:]) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	approval, err := readWindowsRelayV2BudgetApprovalHeld(lease)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	authorized, err := verifyWindowsRelayV2BudgetApproval(approval, marker.RelayID,
		marker.Generation, marker.Predecessor, capacityKey)
	policy, ok := authorized["policy"].(map[string]any)
	if err != nil || !ok || windowsRelayCapacityRecordString(authorized, "approvalDigest") != checkpoint.ApprovalDigest ||
		windowsRelayCapacityRecordString(authorized, "splitDigest") != checkpoint.SplitDigest ||
		windowsRelayCapacityRecordString(authorized, "operationID") != marker.Successor.Operation {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	deny, err := readWindowsRelayDenyPolicyDocument(lease, floor.Project,
		floor.Authority.RelayID, floor.Authority.Generation)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	defer clear(deny.key[:])
	head := windowsRelayMigrationAuthorityHead(floor.Authority.Committed)
	if deny.state["pending"] != nil || !windowsRelayMigrationPolicyMatches(deny.state["head"], head) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	return windowsRelayV2PrelaunchEvidence{head: head, policy: policy,
		maxEnvelopeBytes: checkpoint.MaxEnvelope, physicalDigest: checkpoint.PhysicalDigest,
		checkpointDigest: checkpoint.ReceiptSHA256, splitDigest: checkpoint.SplitDigest,
		approvalDigest: checkpoint.ApprovalDigest}, nil
}

// Must be called under the enrolled stopped Host fence, with the same fresh
// installed pins throughout. The returned plan owns a *new* parked SCM source
// and fresh capabilities; caller must either hand it to the verified launch
// owner or close both. This private path is not a production activation.
func prepareWindowsRelayV2PhysicalLaunchHeld(ctx context.Context, root string,
	lease *windowsRelayHostOperationLease, dir *windowsRelayFloorDirectory,
	installed windowsRelayQualifiedInstalledPlan, policy *windowsRelayInstalledLaunchPolicy,
	pins *windowsRelayInstalledStartPins, capacityKey [32]byte,
	system, service *windows.SID, fence windows.Handle) (windowsRelayVerifiedLaunchPlan, error) {
	var denied windowsRelayVerifiedLaunchPlan
	if ctx == nil || ctx.Err() != nil || policy == nil || pins == nil || system == nil || service == nil ||
		!system.IsWellKnown(windows.WinLocalSystemSid) || !isWindowsRelayServiceSID(service) ||
		!windowsRelayRetirementFence(root, fence) ||
		pins.server == nil || pins.server.Fd() == 0 || !strings.EqualFold(pins.server.Name(), installed.serverImage) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	before, err := readWindowsRelayV2PrelaunchEvidenceHeld(lease, dir, root, installed, capacityKey)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	stopped, closeStopped, err := openWindowsRelayProtectedResetStoppedVerifier(root, fence)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	if stopped() != nil {
		closeStopped()
		return denied, errWindowsRelayV2BudgetPolicy
	}
	closeStopped()
	first, err := policy.qualify(installed)
	if err != nil || !first.validInputs() {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	first.payload, first.checkpoint, err = openWindowsRelayInstalledLaunchCapabilities(installed, system, service)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	closeFirst := func() {
		if first.payload != 0 {
			windows.CloseHandle(first.payload)
			first.payload = 0
		}
		if first.checkpoint != nil {
			first.checkpoint.close()
			first.checkpoint = nil
		}
	}
	defer closeFirst()
	enrollment, err := openWindowsRelayEnrollmentLease(root, system, service)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	first.parked, err = parkWindowsRelaySCMSourceUnderFence(ctx, root, enrollment, fence)
	windows.CloseHandle(enrollment)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	verifyParked := func() error {
		if ctx.Err() != nil || !windowsRelayRetirementFence(root, fence) || !first.parked.alive() {
			return errWindowsRelayV2BudgetPolicy
		}
		return nil
	}
	var manifest string
	verifyErr := runWindowsRelayStoppedV2BudgetBrokerVerifyWorker(ctx, first, pins, verifyParked,
		before.head, before.policy, before.maxEnvelopeBytes, before.physicalDigest, &manifest)
	closeErr := first.parked.close()
	closeFirst()
	if verifyErr != nil || closeErr != nil || !windowsRelayLaunchHex(manifest, 64) ||
		ctx.Err() != nil || !windowsRelayRetirementFence(root, fence) {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	stopped, closeStopped, err = openWindowsRelayProtectedResetStoppedVerifier(root, fence)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	if stopped() != nil {
		closeStopped()
		return denied, errWindowsRelayV2BudgetPolicy
	}
	closeStopped()
	after, err := readWindowsRelayV2PrelaunchEvidenceHeld(lease, dir, root, installed, capacityKey)
	if err != nil || after.head != before.head || after.physicalDigest != before.physicalDigest ||
		after.checkpointDigest != before.checkpointDigest || after.splitDigest != before.splitDigest ||
		after.approvalDigest != before.approvalDigest {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	live, err := policy.qualify(installed)
	if err != nil || !live.validInputs() {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	live.payload, live.checkpoint, err = openWindowsRelayInstalledLaunchCapabilities(installed, system, service)
	if err != nil {
		return denied, errWindowsRelayV2BudgetPolicy
	}
	enrollment, err = openWindowsRelayEnrollmentLease(root, system, service)
	if err != nil {
		windows.CloseHandle(live.payload)
		live.checkpoint.close()
		return denied, errWindowsRelayV2BudgetPolicy
	}
	live.parked, err = parkWindowsRelaySCMSourceUnderFence(ctx, root, enrollment, fence)
	windows.CloseHandle(enrollment)
	if err != nil {
		windows.CloseHandle(live.payload)
		live.checkpoint.close()
		return denied, errWindowsRelayV2BudgetPolicy
	}
	final, finalErr := readWindowsRelayV2PrelaunchEvidenceHeld(lease, dir, root, installed, capacityKey)
	if finalErr != nil || final.head != before.head || final.physicalDigest != before.physicalDigest ||
		final.checkpointDigest != before.checkpointDigest || final.splitDigest != before.splitDigest ||
		final.approvalDigest != before.approvalDigest || !live.parked.alive() ||
		!windowsRelayRetirementFence(root, fence) || ctx.Err() != nil {
		live.parked.close()
		windows.CloseHandle(live.payload)
		live.checkpoint.close()
		return denied, errWindowsRelayV2BudgetPolicy
	}
	parked, payload, checkpoint := live.parked, live.payload, live.checkpoint
	live.releaseCapabilities = sync.OnceFunc(func() {
		_ = parked.close()
		_ = windows.CloseHandle(payload)
		checkpoint.close()
	})
	live.f7PhysicalPrelaunch = true
	return live, nil
}
