//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"maps"
	"path/filepath"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

type windowsRelayProtectedResetPhase uint8

const (
	windowsRelayProtectedResetPrepared windowsRelayProtectedResetPhase = iota + 1
	windowsRelayProtectedResetReady
	windowsRelayProtectedResetIssued
	windowsRelayProtectedResetCommitPending
	windowsRelayProtectedResetCommitted
)

func classifyWindowsRelayProtectedResetPhase(scope windowsRelayProtectedResetScope,
	floor relayfloor.Floor, document *windowsRelayDenyPolicyDocument) (windowsRelayProtectedResetPhase, error) {
	protocol := scope.Protocol
	if protocol == 0 {
		protocol = 3
	}
	if !scope.valid() || document == nil || floor.MinimumProtocol != protocol || floor.Project != scope.Project ||
		floor.Authority.Pending != nil || floor.Authority.GenesisAvailable != nil {
		return 0, errWindowsRelayProtectedReset
	}
	// stageGenerationReset and commitGenerationReset are validators that also
	// update their receiver. Classifying a checkpoint must remain read-only.
	copyDocument := *document
	copyDocument.state = maps.Clone(document.state)
	document = &copyDocument
	if scope.matchesFloor(&floor, relayfloor.CommitReset) && floor.Authority.Generation == scope.Generation {
		changed, err := document.commitGenerationReset(scope.PreviousGeneration, scope.Generation,
			scope.PreviousHead, scope.Head, scope.PolicyDigest)
		if err != nil {
			return 0, errWindowsRelayProtectedReset
		}
		if changed {
			return windowsRelayProtectedResetCommitPending, nil
		}
		return windowsRelayProtectedResetCommitted, nil
	}
	if floor.Authority.Quarantined == nil || !*floor.Authority.Quarantined {
		return 0, errWindowsRelayProtectedReset
	}
	if !scope.matchesFloor(&floor, relayfloor.StageReset) &&
		!scope.matchesFloor(&floor, relayfloor.AuthorizeReset) &&
		!scope.matchesFloor(&floor, relayfloor.CommitReset) {
		return 0, errWindowsRelayProtectedReset
	}
	changed, err := document.stageGenerationReset(scope.PreviousGeneration, scope.Generation,
		scope.PreviousHead, scope.Head, scope.PolicyDigest)
	if err != nil {
		return 0, errWindowsRelayProtectedReset
	}
	reset := floor.Authority.Reset
	if reset == nil {
		return windowsRelayProtectedResetPrepared, nil
	}
	if changed {
		return 0, errWindowsRelayProtectedReset
	}
	if reset.Phase == "ready" {
		return windowsRelayProtectedResetReady, nil
	}
	if reset.Phase == "issued" {
		return windowsRelayProtectedResetIssued, nil
	}
	return 0, errWindowsRelayProtectedReset
}

// Requalify a durable decision after a crash. This accepts only clean native F
// checkpoints with matching protected deny-policy state. An ambiguous Host
// lifecycle INTENT remains quarantined until its exact transition is replayed
// through the separate native transition primitive; it cannot start a peer.
func qualifyWindowsRelayProtectedResetResumeHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, fence windows.Handle, owner *windows.SID,
	runtimeID string) (windowsRelayProtectedResetScope, windowsRelayRetirementScope,
	[sha256.Size]byte, windowsRelayProtectedResetPhase, error) {
	var noDigest [sha256.Size]byte
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		!windowsRelayRetirementFence(root, fence) {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	path := filepath.Join(lease.control, "relay-reset-operation.json")
	journalACL := func(handle windows.Handle) bool { return windowsRelayFloorKeySecurity(handle, owner, false) }
	consentRaw, err := readWindowsRelayPlanFileWithControlShare(path, windowsRelayRetirementLimit, journalACL, true)
	if err != nil {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	record, err := readWindowsRelayProtectedResetRecordHeld(lease, owner, consentRaw, runtimeID)
	if err != nil {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	if record.Request.Root != root || record.Offer.Mode != "new" && record.Offer.Mode != "resume" ||
		qualifyWindowsRelayResetOffer(record.Request, record.Offer,
			windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity) != nil {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	retirement, serverDigest, err := qualifyWindowsRelayResetConsent(record.Request, record.Offer, fence, consentRaw)
	if err != nil || retirement.Proposal != record.Proposal || retirement.Generation != record.Generation {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	scope, err := record.scope(runtimeID)
	if err != nil {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil || snapshot.state != windowsRelayFloorClean {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	policyGeneration := scope.PreviousGeneration
	if floor.Authority.Generation == scope.Generation {
		policyGeneration = scope.Generation
	}
	document, err := readWindowsRelayDenyPolicyDocument(lease, scope.Project, scope.RelayID, policyGeneration)
	if err != nil {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	defer clear(document.key[:])
	phase, err := classifyWindowsRelayProtectedResetPhase(scope, floor, &document)
	if err != nil || ctx.Err() != nil || !windowsRelayRetirementFence(root, fence) {
		return windowsRelayProtectedResetScope{}, windowsRelayRetirementScope{}, noDigest, 0, errWindowsRelayProtectedReset
	}
	return scope, retirement, serverDigest, phase, nil
}
