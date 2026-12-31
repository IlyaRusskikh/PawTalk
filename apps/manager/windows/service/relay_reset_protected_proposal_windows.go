//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

func windowsRelayResetOfferProtocolMatches(protocol int, head relayfloor.Head, offer windowsRelayResetOffer) bool {
	if protocol == 3 {
		return offer.ResetProtocol == 0 && offer.PreviousHead == nil
	}
	return (protocol >= 4 && protocol <= 6) && offer.ResetProtocol == protocol &&
		offer.PreviousHead != nil && offer.PreviousHead.valid() && offer.PreviousHead.floor() == head
}

// The Python inspection child verifies installed release bytes and room
// selection, but it cannot attest native F. Only this Host-side check turns
// that read-only candidate into an operator-facing protected proposal.
func qualifyWindowsRelayProtectedResetProposal(ctx context.Context, root string, fence windows.Handle,
	request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer) (windowsRelayResetProposal, bool, error) {
	var denied windowsRelayResetProposal
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	raw, err := readWindowsRelayPlanFile(filepath.Join(control, "relay-recovery-floor.json"), 4096,
		windowsRelayRegistrationAnchorSecurity)
	if err != nil {
		raw, err = readWindowsRelayPlanFile(filepath.Join(control, "relay-recovery-floor.json"), 4096,
			windowsRelayFloorControlSecurity)
	}
	if err != nil {
		return denied, false, errWindowsRelayProtectedReset
	}
	seen, err := relayfloor.Decode(raw)
	if err != nil {
		return denied, false, errWindowsRelayProtectedReset
	}
	if seen.MinimumProtocol < 3 {
		return denied, false, nil
	}
	if !windowsRelayResetOfferProtocolMatches(seen.MinimumProtocol, seen.Authority.Committed, offer) ||
		(offer.Mode != "new" && offer.Mode != "resume") || ctx == nil || ctx.Err() != nil {
		return denied, true, errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil || plan.Project != seen.Project || plan.RelayID != seen.Authority.RelayID ||
		plan.Generation != seen.Authority.Generation || offer.PreviousGeneration != plan.Generation {
		return denied, true, errWindowsRelayProtectedReset
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return denied, true, errWindowsRelayProtectedReset
	}
	defer lease.close()
	proposal, err := qualifyWindowsRelayProtectedResetProposalHeld(ctx, lease, root, fence, request, offer)
	return proposal, true, err
}

func qualifyWindowsRelayProtectedResetProposalHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, fence windows.Handle, request windowsRelayInstalledPlanRequest,
	offer windowsRelayResetOffer) (windowsRelayResetProposal, error) {
	var denied windowsRelayResetProposal
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 ||
		(offer.Mode != "new" && offer.Mode != "resume") {
		return denied, errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	// The Python inspection child has exited and released operation.lock.
	// Recheck installed bytes, verified images, selected room and restore
	// marker under our own lease before pinning the native Host proposal.
	if qualifyWindowsRelayResetOffer(request, offer, windowsRelayRegistrationAnchorSecurity,
		windowsRelayPlanDataOwnerSecurity) != nil {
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
	floor, err := relayfloor.Decode(snapshot.raw)
	a := floor.Authority
	if err != nil || !windowsRelayResetOfferProtocolMatches(floor.MinimumProtocol, a.Committed, offer) ||
		floor.Project != plan.Project || a.RelayID != plan.RelayID ||
		a.Generation != plan.Generation || a.Quarantined == nil || !*a.Quarantined ||
		a.Pending != nil || a.Reset != nil || a.GenesisAvailable != nil ||
		!windowsRelayLaunchHex(a.Committed.Operation, 64) || !windowsRelayLaunchHex(a.Committed.Digest, 64) {
		return denied, errWindowsRelayProtectedReset
	}
	document, err := readWindowsRelayDenyPolicyDocument(lease, plan.Project, plan.RelayID, plan.Generation)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	defer clear(document.key[:])
	head, valid := windowsRelayDenyPolicyHead(document.state["head"])
	_, digest, err := document.projectedRows(nil)
	if !valid || head.floor() != a.Committed || err != nil || document.state["pending"] != nil {
		return denied, errWindowsRelayProtectedReset
	}
	fenceIdentity, err := windowsRelayRetirementObject(fence, false)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	floorHash := sha256.Sum256(snapshot.raw)
	fields := []string{plan.Project, plan.RelayID, plan.Generation, plan.InstalledSHA256, plan.ServerSHA256,
		fmt.Sprintf("%08x", fenceIdentity.Volume), fmt.Sprintf("%016x", fenceIdentity.File),
		offer.Room.VolumeSerial, offer.Room.FileIndex, offer.RestoreOperation, digest, hex.EncodeToString(floorHash[:])}
	fields = append(fields, head.fields()...)
	if offer.ResetProtocol > 3 {
		fields = append(fields, fmt.Sprintf("%d", offer.ResetProtocol))
		fields = append(fields, offer.PreviousHead.fields()...)
	}
	frame, err := windowsRelayHostFrame("pawtalk/windows/native-relay-protected-reset-proposal/v1", fields)
	if err != nil || ctx.Err() != nil {
		return denied, errWindowsRelayProtectedReset
	}
	proposal := sha256.Sum256(frame)
	value := hex.EncodeToString(proposal[:])
	if offer.Mode == "resume" && offer.Proposal != value {
		return denied, errWindowsRelayProtectedReset
	}
	return windowsRelayResetProposal{Proposal: value, Mode: offer.Mode,
		PreviousGeneration: plan.Generation}, nil
}
