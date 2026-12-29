//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func readWindowsRelayRolloverFile(path string, limit int64, check func(windows.Handle) bool) ([]byte, bool, error) {
	raw, err := readWindowsRelayPlanFileWithControlShare(path, limit, check, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return raw, err == nil, err
}

func resolveWindowsRelayRolloverBytes(active []byte, activeFound bool,
	archived []byte, archivedFound bool) ([]byte, error) {
	if archivedFound {
		if activeFound && !bytes.Equal(active, archived) {
			return nil, errWindowsRelayProtectedReset
		}
		return archived, nil
	}
	if !activeFound {
		return nil, errWindowsRelayProtectedReset
	}
	return active, nil
}

type windowsRelayRolloverFileOps struct {
	readArchive   func(int) ([]byte, bool, error)
	createArchive func(int, []byte) error
	removeFixed   func(int) error
	flush         func() error
}

// Archive all three exact predecessor records before removing either active
// consent or scope. The caller has already verified the Host, result and all
// source bytes. Each step is replayable after process termination.
func commitWindowsRelayRolloverFiles(active [3][]byte, present [3]bool,
	ops windowsRelayRolloverFileOps) error {
	if ops.readArchive == nil || ops.createArchive == nil || ops.removeFixed == nil || ops.flush == nil {
		return errWindowsRelayProtectedReset
	}
	for i := range active {
		_, exists, err := ops.readArchive(i)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		if !exists {
			if ops.createArchive(i, active[i]) != nil || ops.flush() != nil {
				return errWindowsRelayProtectedReset
			}
		}
		confirmed, exists, err := ops.readArchive(i)
		if err != nil || !exists || !bytes.Equal(confirmed, active[i]) {
			return errWindowsRelayProtectedReset
		}
	}
	if ops.flush() != nil {
		return errWindowsRelayProtectedReset
	}
	for i := 0; i < 2; i++ {
		if present[i] && (ops.removeFixed(i) != nil || ops.flush() != nil) {
			return errWindowsRelayProtectedReset
		}
	}
	return nil
}

func qualifyWindowsRelayPriorResetRollover(record windowsRelayProtectedResetRecord,
	marker windowsRelayProtectedCommunityHandoff, result windowsRelayProtectedResetResult,
	project, relayID, currentGeneration, proposal string) bool {
	return record.Schema == 1 && marker.valid() && result.valid() &&
		record.Project == project && marker.Project == project && result.Project == project &&
		record.RelayID == relayID && marker.RelayID == relayID && result.RelayID == relayID &&
		record.Generation == currentGeneration && marker.Generation == currentGeneration &&
		result.Generation == currentGeneration && record.Proposal != proposal &&
		marker.Proposal == record.Proposal && marker.Previous == record.PreviousGeneration &&
		marker.Operation == record.Head.Operation && result.OperationID == record.Head.Operation &&
		marker.Head == record.Head && marker.PolicyDigest == record.PolicyDigest
}

func qualifyWindowsRelayPriorHandoffReplacementHeld(lease *windowsRelayHostOperationLease,
	owner *windows.SID, scope windowsRelayProtectedResetScope, existing []byte) bool {
	if lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() || !scope.valid() {
		return false
	}
	result, found, err := readWindowsRelayProtectedResetResult(filepath.Join(lease.control, "relay-reset-result.json"))
	if err != nil || !found || result.Generation != scope.PreviousGeneration {
		return false
	}
	journalACL := func(h windows.Handle) bool { return windowsRelayFloorKeySecurity(h, owner, false) }
	read := func(name string) ([]byte, bool, error) {
		return readWindowsRelayRolloverFile(filepath.Join(lease.control, name+result.OperationID+".json"),
			windowsRelayRetirementLimit, journalACL)
	}
	consent, okConsent, errConsent := read("relay-reset-operation-")
	protected, okProtected, errProtected := read("relay-reset-protected-scope-")
	markerRaw, okMarker, errMarker := read("relay-reset-community-handoff-")
	if errConsent != nil || errProtected != nil || errMarker != nil ||
		!okConsent || !okProtected || !okMarker || !bytes.Equal(markerRaw, existing) {
		return false
	}
	record, err := decodeWindowsRelayProtectedResetRecord(protected, consent, "00000000000000000000000000000000")
	marker, markerErr := decodeWindowsRelayProtectedCommunityHandoff(markerRaw)
	if err != nil || markerErr != nil ||
		!qualifyWindowsRelayPriorResetRollover(record, marker, result,
			scope.Project, scope.RelayID, scope.PreviousGeneration, scope.Proposal) {
		return false
	}
	recorded, err := windowsRelayProtectedResetRecordedHeld(lease, record.Project, record.RelayID,
		record.Generation, record.Head.Operation)
	return err == nil && recorded
}

// Archive a completed predecessor before writing a new fixed-name consent.
// The Community-only handoff remains in its active slot until a new committed
// reset publishes an exact successor. A crash at any archive/remove boundary
// is replayed against the immutable archived bytes and terminal result.
func rolloverWindowsRelayProtectedResetHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, fence windows.Handle, request windowsRelayInstalledPlanRequest,
	offer windowsRelayResetOffer, owner *windows.SID) error {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		!windowsRelayRetirementFence(root, fence) || offer.Mode != "new" {
		return errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	current, found, err := readWindowsRelayProtectedResetResult(filepath.Join(lease.control, "relay-reset-result.json"))
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	consentPath := filepath.Join(lease.control, "relay-reset-operation.json")
	scopePath := filepath.Join(lease.control, "relay-reset-protected-scope.json")
	markerPath := filepath.Join(lease.control, "relay-reset-community-handoff-v1.json")
	journalACL := func(h windows.Handle) bool { return windowsRelayFloorKeySecurity(h, owner, false) }
	consent, consentFound, err := readWindowsRelayRolloverFile(consentPath, windowsRelayRetirementLimit, journalACL)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	if consentFound {
		var active windowsRelayResetConsent
		if json.Unmarshal(consent, &active) != nil {
			return errWindowsRelayProtectedReset
		}
		if active.WindowsConsent.Proposal == offer.Proposal {
			return nil // retry of the current decision, not predecessor rotation
		}
	}
	scope, scopeFound, err := readWindowsRelayRolloverFile(scopePath, windowsRelayRetirementLimit, journalACL)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	marker, markerFound, err := readWindowsRelayRolloverFile(markerPath, 2048, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	if !found {
		if consentFound || scopeFound || markerFound {
			return errWindowsRelayProtectedReset
		}
		return nil // first protected reset
	}
	if current.Project != plan.Project || current.RelayID != plan.RelayID ||
		current.Generation != plan.Generation || !markerFound {
		return errWindowsRelayProtectedReset
	}
	paths := [3]string{
		filepath.Join(lease.control, "relay-reset-operation-"+current.OperationID+".json"),
		filepath.Join(lease.control, "relay-reset-protected-scope-"+current.OperationID+".json"),
		filepath.Join(lease.control, "relay-reset-community-handoff-"+current.OperationID+".json"),
	}
	active := [3][]byte{consent, scope, marker}
	present := [3]bool{consentFound, scopeFound, markerFound}
	checks := [3]func(windows.Handle) bool{journalACL, journalACL, journalACL}
	for i := range paths {
		archived, exists, err := readWindowsRelayRolloverFile(paths[i], windowsRelayRetirementLimit, checks[i])
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		active[i], err = resolveWindowsRelayRolloverBytes(active[i], present[i], archived, exists)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
	}
	record, err := decodeWindowsRelayProtectedResetRecord(active[1], active[0], "00000000000000000000000000000000")
	priorMarker, markerErr := decodeWindowsRelayProtectedCommunityHandoff(active[2])
	if err != nil || markerErr != nil ||
		!qualifyWindowsRelayPriorResetRollover(record, priorMarker, current,
			plan.Project, plan.RelayID, plan.Generation, offer.Proposal) {
		return errWindowsRelayProtectedReset
	}
	recorded, err := windowsRelayProtectedResetRecordedHeld(lease, record.Project, record.RelayID,
		record.Generation, record.Head.Operation)
	if err != nil || !recorded {
		return errWindowsRelayProtectedReset
	}
	return commitWindowsRelayRolloverFiles(active, present, windowsRelayRolloverFileOps{
		readArchive: func(i int) ([]byte, bool, error) {
			return readWindowsRelayRolloverFile(paths[i], windowsRelayRetirementLimit, checks[i])
		},
		createArchive: func(i int, raw []byte) error { return windowsRelayCapacityCreateProtected(paths[i], owner, raw) },
		removeFixed: func(i int) error {
			if ctx.Err() != nil {
				return errWindowsRelayProtectedReset
			}
			return os.Remove([]string{consentPath, scopePath}[i])
		},
		flush: func() error { return windowsRelayCapacityFlushControl(lease) },
	})
}
