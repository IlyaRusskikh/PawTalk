//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

// Recheck native Host lineage, protected policy, consent, installed room and
// the exact Community-only handoff under operation.lock after health succeeds.
// This is intentionally independent of the stopped-fence writer used to
// create the new generation: the Community service is running now.
func qualifyWindowsRelayProtectedResetFinishHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, owner *windows.SID, operation string) (windowsRelayProtectedCommunityHandoff, error) {
	var denied windowsRelayProtectedCommunityHandoff
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		!windowsRelayLaunchHex(operation, 64) {
		return denied, errWindowsRelayProtectedReset
	}
	marker, err := readWindowsRelayProtectedCommunityHandoff(root, operation)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	consentRaw, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-reset-operation.json"),
		windowsRelayRetirementLimit, func(h windows.Handle) bool { return windowsRelayFloorKeySecurity(h, owner, false) }, true)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	record, err := readWindowsRelayProtectedResetRecordHeld(lease, owner, consentRaw, strings.Repeat("0", 32))
	if err != nil || record.Project != marker.Project || record.RelayID != marker.RelayID ||
		record.PreviousGeneration != marker.Previous || record.Generation != marker.Generation ||
		record.Head != marker.Head || record.PolicyDigest != marker.PolicyDigest ||
		record.Proposal != marker.Proposal ||
		record.Offer.Room.VolumeSerial != fmt.Sprintf("%08x", marker.Room.Volume) ||
		record.Offer.Room.FileIndex != fmt.Sprintf("%016x", marker.Room.File) ||
		record.Request.Root != root {
		return denied, errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(record.Request, record.Offer.Plan)
	if err != nil || plan.InstalledSHA256 != marker.InstalledSHA256 ||
		plan.ServerSHA256 != marker.ServerSHA256 || plan.Volume != marker.Volume {
		return denied, errWindowsRelayProtectedReset
	}
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil || snapshot.state != windowsRelayFloorClean {
		return denied, errWindowsRelayProtectedReset
	}
	floorHash := sha256.Sum256(snapshot.raw)
	if hex.EncodeToString(floorHash[:]) != marker.FloorSHA256 {
		return denied, errWindowsRelayProtectedReset
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	protocol := record.ResetProtocol
	if record.Schema == 1 {
		protocol = 3
	}
	if err != nil || floor.Project != marker.Project || floor.MinimumProtocol != protocol ||
		floor.Authority.RelayID != marker.RelayID || floor.Authority.Generation != marker.Generation ||
		floor.Authority.Committed != marker.Head.floor() || floor.Authority.Pending != nil ||
		floor.Authority.Reset != nil || floor.Authority.Quarantined == nil || !*floor.Authority.Quarantined {
		return denied, errWindowsRelayProtectedReset
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lease, marker.Project, marker.RelayID, marker.Generation)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	defer clear(policy.key[:])
	head, valid := windowsRelayDenyPolicyHead(policy.state["head"])
	_, digest, err := policy.projectedRows(nil)
	if !valid || head != marker.Head || policy.state["pending"] != nil ||
		err != nil || digest != marker.PolicyDigest {
		return denied, errWindowsRelayProtectedReset
	}
	return marker, nil
}
