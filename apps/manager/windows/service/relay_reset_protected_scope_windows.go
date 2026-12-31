//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"pawtalk/manager-host/relayfloor"
)

// Persist the exact predecessor and deny-policy commitment before STAGE_RESET.
// The operator consent alone does not carry either of them. A crash after
// STAGE_RESET must reuse these bytes; deriving a new predecessor from the
// changed F would silently drop the original deny-policy contract.
type windowsRelayProtectedResetRecord struct {
	Schema             int                              `json:"schema"`
	ResetProtocol      int                              `json:"resetProtocol,omitempty"`
	ConsentSHA256      string                           `json:"consentSHA256"`
	Project            string                           `json:"project"`
	RelayID            string                           `json:"relayId"`
	PreviousGeneration string                           `json:"previousGeneration"`
	Generation         string                           `json:"generation"`
	PreviousHead       windowsRelayDenyTransitionHead   `json:"previousHead"`
	Head               windowsRelayDenyTransitionHead   `json:"head"`
	PolicyDigest       string                           `json:"policyDigest"`
	Proposal           string                           `json:"proposal"`
	Request            windowsRelayInstalledPlanRequest `json:"request"`
	Offer              windowsRelayResetOffer           `json:"offer"`
}

func (record windowsRelayProtectedResetRecord) sameDurableDecision(other windowsRelayProtectedResetRecord) bool {
	return record.Schema == other.Schema && record.ConsentSHA256 == other.ConsentSHA256 &&
		record.ResetProtocol == other.ResetProtocol &&
		record.Project == other.Project && record.RelayID == other.RelayID &&
		record.PreviousGeneration == other.PreviousGeneration && record.Generation == other.Generation &&
		record.PreviousHead == other.PreviousHead && record.Head == other.Head &&
		record.PolicyDigest == other.PolicyDigest && record.Proposal == other.Proposal
}

func (record windowsRelayProtectedResetRecord) scope(runtimeID string) (windowsRelayProtectedResetScope, error) {
	scope := windowsRelayProtectedResetScope{Project: record.Project, RelayID: record.RelayID,
		PreviousGeneration: record.PreviousGeneration, Generation: record.Generation,
		RuntimeID: runtimeID, PreviousHead: record.PreviousHead, Head: record.Head,
		PolicyDigest: record.PolicyDigest, Proposal: record.Proposal}
	if record.Schema == 1 {
		if record.ResetProtocol != 0 {
			return windowsRelayProtectedResetScope{}, errWindowsRelayProtectedReset
		}
		scope.Protocol = 3
	} else if record.Schema == 2 && (record.ResetProtocol == 4 || record.ResetProtocol == 5) {
		scope.Protocol = record.ResetProtocol
	} else {
		return windowsRelayProtectedResetScope{}, errWindowsRelayProtectedReset
	}
	if !windowsRelayLaunchHex(record.ConsentSHA256, 64) || !scope.valid() {
		return windowsRelayProtectedResetScope{}, errWindowsRelayProtectedReset
	}
	return scope, nil
}

func decodeWindowsRelayProtectedResetRecord(raw, consentRaw []byte, runtimeID string) (windowsRelayProtectedResetRecord, error) {
	var denied windowsRelayProtectedResetRecord
	if len(raw) == 0 || len(raw) > windowsRelayRetirementLimit || len(consentRaw) == 0 {
		return denied, errWindowsRelayProtectedReset
	}
	var record windowsRelayProtectedResetRecord
	if json.Unmarshal(raw, &record) != nil {
		return denied, errWindowsRelayProtectedReset
	}
	keys := []string{"schema", "consentSHA256", "project", "relayId", "previousGeneration", "generation", "previousHead", "head", "policyDigest", "proposal", "request", "offer"}
	if record.Schema == 2 {
		keys = append(keys, "resetProtocol")
	}
	if !windowsRelayResetExactObject(raw, keys...) {
		return denied, errWindowsRelayProtectedReset
	}
	canonical, err := json.Marshal(record)
	consentDigest := sha256.Sum256(consentRaw)
	if err != nil || !bytes.Equal(canonical, raw) || record.ConsentSHA256 != hex.EncodeToString(consentDigest[:]) {
		return denied, errWindowsRelayProtectedReset
	}
	if _, err := record.scope(runtimeID); err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	var consent windowsRelayResetConsent
	if json.Unmarshal(consentRaw, &consent) != nil ||
		(record.Schema == 1 && (consent.Schema != 1 || consent.ResetProtocol != 0 ||
			consent.PreviousHead != nil || record.Offer.ResetProtocol != 0 ||
			record.Offer.PreviousHead != nil)) ||
		record.Project != consent.Project ||
		(record.Schema == 2 && (consent.Schema != 2 || record.ResetProtocol != consent.ResetProtocol ||
			record.Offer.ResetProtocol != record.ResetProtocol || record.Offer.PreviousHead == nil ||
			consent.PreviousHead == nil || *record.Offer.PreviousHead != record.PreviousHead ||
			*consent.PreviousHead != record.PreviousHead)) ||
		record.RelayID != consent.RelayID || record.PreviousGeneration != consent.PreviousGeneration ||
		record.Generation != consent.Generation || record.Proposal != consent.WindowsConsent.Proposal ||
		record.Offer.Proposal != record.Proposal || record.Offer.PreviousGeneration != record.PreviousGeneration ||
		record.Offer.RestoreOperation != consent.RestoreOperation ||
		record.Offer.Room != consent.WindowsConsent.Witness.Room ||
		record.Head.Revision != uint64(consent.Head.Revision) ||
		record.Head.Operation != consent.Head.Operation || record.Head.Digest != consent.Head.Digest {
		return denied, errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(record.Request, record.Offer.Plan)
	if err != nil || plan.Project != record.Project || plan.RelayID != record.RelayID ||
		plan.Generation != record.PreviousGeneration || plan.InstalledSHA256 != consent.WindowsConsent.Witness.Installed ||
		plan.ServerSHA256 != consent.WindowsConsent.Witness.Server || plan.Volume != consent.Volume {
		return denied, errWindowsRelayProtectedReset
	}
	return record, nil
}

func readWindowsRelayProtectedResetRecordHeld(lease *windowsRelayHostOperationLease, owner *windows.SID,
	consentRaw []byte, runtimeID string) (windowsRelayProtectedResetRecord, error) {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() {
		return windowsRelayProtectedResetRecord{}, errWindowsRelayProtectedReset
	}
	path := filepath.Join(lease.control, "relay-reset-protected-scope.json")
	authorize := func(handle windows.Handle) bool { return windowsRelayFloorKeySecurity(handle, owner, false) }
	raw, err := readWindowsRelayPlanFileWithControlShare(path, windowsRelayRetirementLimit, authorize, true)
	if err != nil {
		return windowsRelayProtectedResetRecord{}, errWindowsRelayProtectedReset
	}
	return decodeWindowsRelayProtectedResetRecord(raw, consentRaw, runtimeID)
}

func writeWindowsRelayProtectedResetRecordHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, fence windows.Handle, request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer,
	consentRaw []byte, owner *windows.SID) error {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() {
		return errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	var consent windowsRelayResetConsent
	if json.Unmarshal(consentRaw, &consent) != nil || consent.WindowsConsent.Proposal != offer.Proposal ||
		consent.Project != plan.Project || consent.RelayID != plan.RelayID ||
		consent.PreviousGeneration != plan.Generation || !windowsRelayLaunchHex(consent.Generation, 64) ||
		consent.Head.Revision != 1 {
		return errWindowsRelayProtectedReset
	}
	dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil || snapshot.state != windowsRelayFloorClean {
		return errWindowsRelayProtectedReset
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil || !windowsRelayResetOfferProtocolMatches(floor.MinimumProtocol, floor.Authority.Committed, offer) ||
		floor.Project != plan.Project ||
		floor.Authority.RelayID != plan.RelayID || floor.Authority.Generation != plan.Generation ||
		floor.Authority.Quarantined == nil || !*floor.Authority.Quarantined ||
		floor.Authority.Pending != nil || floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil {
		return errWindowsRelayProtectedReset
	}
	document, err := readWindowsRelayDenyPolicyDocument(lease, plan.Project, plan.RelayID, plan.Generation)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	defer clear(document.key[:])
	prior, valid := windowsRelayDenyPolicyHead(document.state["head"])
	_, digest, err := document.projectedRows(nil)
	if !valid || err != nil || document.state["pending"] != nil || prior.floor() != floor.Authority.Committed {
		return errWindowsRelayProtectedReset
	}
	value := sha256.Sum256(consentRaw)
	record := windowsRelayProtectedResetRecord{Schema: 1, ConsentSHA256: hex.EncodeToString(value[:]),
		Project: plan.Project, RelayID: plan.RelayID, PreviousGeneration: plan.Generation,
		Generation: consent.Generation, PreviousHead: prior,
		Head: windowsRelayDenyTransitionHead{Revision: uint64(consent.Head.Revision),
			Operation: consent.Head.Operation, Digest: consent.Head.Digest},
		PolicyDigest: digest, Proposal: offer.Proposal, Request: request, Offer: offer}
	if offer.ResetProtocol == 4 || offer.ResetProtocol == 5 {
		record.Schema, record.ResetProtocol = 2, offer.ResetProtocol
	}
	scope, err := record.scope(strings.Repeat("0", 32))
	if err != nil || !scope.matchesFloor(&floor, relayfloor.StageReset) {
		return errWindowsRelayProtectedReset
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > windowsRelayRetirementLimit {
		return errWindowsRelayProtectedReset
	}
	path := filepath.Join(lease.control, "relay-reset-protected-scope.json")
	authorize := func(handle windows.Handle) bool { return windowsRelayFloorKeySecurity(handle, owner, false) }
	if existing, err := readWindowsRelayPlanFileWithControlShare(path, windowsRelayRetirementLimit, authorize, true); err == nil {
		persisted, err := decodeWindowsRelayProtectedResetRecord(existing, consentRaw, strings.Repeat("0", 32))
		if err != nil || !persisted.sameDurableDecision(record) ||
			qualifyWindowsRelayResetOffer(persisted.Request, persisted.Offer,
				windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity) != nil {
			return errWindowsRelayProtectedReset
		}
		if _, _, err := qualifyWindowsRelayResetConsent(persisted.Request, persisted.Offer, fence, consentRaw); err != nil {
			return errWindowsRelayProtectedReset
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return errWindowsRelayProtectedReset
	}
	if ctx.Err() != nil || windowsRelayCapacityCreateProtected(path, owner, encoded) != nil ||
		windowsRelayCapacityFlushControl(lease) != nil {
		return errWindowsRelayProtectedReset
	}
	stored, err := readWindowsRelayPlanFileWithControlShare(path, windowsRelayRetirementLimit, authorize, true)
	if err != nil || !bytes.Equal(stored, encoded) {
		return errWindowsRelayProtectedReset
	}
	return nil
}
