//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

type windowsRelayResetBoundedOutput struct{ bytes.Buffer }

func (output *windowsRelayResetBoundedOutput) Write(value []byte) (int, error) {
	if output.Len()+len(value) > 4096 {
		return 0, errWindowsRelayProtectedReset
	}
	return output.Buffer.Write(value)
}

// Store one exact operator decision before touching either F or old payloads.
// The caller holds the stopped-room fence and operation.lock. The head comes
// from the pinned, verified Server's pristine genesis-plan mode.
// A retry needs a new explicit operator authorization of the same proposal.
func prepareWindowsRelayProtectedResetConsentHeld(ctx context.Context, lease *windowsRelayHostOperationLease,
	root string, fence windows.Handle, request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer,
	confirmedProposal string, owner *windows.SID, authorized func() bool) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || lease == nil || lease.file == 0 || owner == nil || !owner.IsValid() ||
		!windowsRelayLaunchHex(confirmedProposal, 64) || authorized == nil || !authorized() {
		return nil, errWindowsRelayProtectedReset
	}
	proposal, err := qualifyWindowsRelayProtectedResetProposalHeld(ctx, lease, root, fence, request, offer)
	if err != nil || proposal.Proposal != confirmedProposal ||
		(proposal.Mode != "new" && proposal.Mode != "resume") {
		return nil, errWindowsRelayProtectedReset
	}
	offer.Proposal = proposal.Proposal
	if offer.Mode == "new" && rolloverWindowsRelayProtectedResetHeld(ctx, lease, root, fence, request, offer, owner) != nil {
		return nil, errWindowsRelayProtectedReset
	}
	path := filepath.Join(lease.control, "relay-reset-operation.json")
	journalACL := func(handle windows.Handle) bool { return windowsRelayFloorKeySecurity(handle, owner, false) }
	if _, statErr := os.Lstat(path); statErr == nil {
		raw, err := readWindowsRelayPlanFileWithControlShare(path, windowsRelayRetirementLimit,
			journalACL, true)
		if err != nil {
			return nil, errWindowsRelayProtectedReset
		}
		scope, _, err := qualifyWindowsRelayResetConsent(request, offer, fence, raw)
		if err != nil || scope.Proposal != confirmedProposal || !authorized() || ctx.Err() != nil {
			return nil, errWindowsRelayProtectedReset
		}
		if writeWindowsRelayProtectedResetRecordHeld(ctx, lease, root, fence, request, offer, raw, owner) != nil || !authorized() {
			return nil, errWindowsRelayProtectedReset
		}
		return raw, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, errWindowsRelayProtectedReset
	}
	var generationBytes, operationBytes [32]byte
	if _, err := rand.Read(generationBytes[:]); err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	if _, err := rand.Read(operationBytes[:]); err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	generation, operation := hex.EncodeToString(generationBytes[:]), hex.EncodeToString(operationBytes[:])
	if generation == proposal.PreviousGeneration {
		return nil, errWindowsRelayProtectedReset
	}
	head, err := deriveWindowsRelayProtectedResetHead(ctx, root, request, offer, generation, operation, lease)
	if err != nil || !head.valid() || head.Revision != 1 || head.Operation != operation {
		return nil, errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	installed, err := readWindowsRelayPlanFile(filepath.Join(lease.control, "installed.json"), 4*1024*1024,
		windowsRelayRegistrationAnchorSecurity)
	installedDigest := sha256.Sum256(installed)
	if err != nil || hex.EncodeToString(installedDigest[:]) != plan.InstalledSHA256 {
		return nil, errWindowsRelayProtectedReset
	}
	fields, err := windowsRelayPlanJSONObject(installed)
	var image string
	if err != nil || !windowsRelayPlanString(fields["image"], &image) || image == "" {
		return nil, errWindowsRelayProtectedReset
	}
	fenceIdentity, err := windowsRelayRetirementObject(fence, false)
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	consent := windowsRelayResetConsent{Schema: 1, Project: plan.Project, Volume: plan.Volume, Image: image,
		PreviousRelayID: plan.RelayID, PreviousGeneration: plan.Generation, RelayID: plan.RelayID,
		Generation: generation, RestoreOperation: offer.RestoreOperation}
	if offer.ResetProtocol >= 4 && offer.ResetProtocol <= 6 {
		consent.Schema, consent.ResetProtocol = 2, offer.ResetProtocol
		consent.PreviousHead = offer.PreviousHead
	}
	consent.Head.Revision = int64(head.Revision)
	consent.Head.Operation = head.Operation
	consent.Head.Digest = head.Digest
	consent.WindowsConsent.Proposal = confirmedProposal
	consent.WindowsConsent.Witness.Installed = plan.InstalledSHA256
	consent.WindowsConsent.Witness.Server = plan.ServerSHA256
	consent.WindowsConsent.Witness.Room = offer.Room
	consent.WindowsConsent.Witness.Fence.VolumeSerial = fmt.Sprintf("%08x", fenceIdentity.Volume)
	consent.WindowsConsent.Witness.Fence.FileIndex = fmt.Sprintf("%016x", fenceIdentity.File)
	raw, err := json.Marshal(consent)
	if err != nil || len(raw) > windowsRelayRetirementLimit || !authorized() || ctx.Err() != nil {
		return nil, errWindowsRelayProtectedReset
	}
	if _, _, err := qualifyWindowsRelayResetConsent(request, offer, fence, raw); err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	if windowsRelayCapacityCreateProtected(path, owner, raw) != nil || windowsRelayCapacityFlushControl(lease) != nil {
		return nil, errWindowsRelayProtectedReset
	}
	saved, err := readWindowsRelayPlanFileWithControlShare(path, windowsRelayRetirementLimit,
		journalACL, true)
	if err != nil || !bytes.Equal(saved, raw) || !authorized() || ctx.Err() != nil {
		return nil, errWindowsRelayProtectedReset
	}
	if writeWindowsRelayProtectedResetRecordHeld(ctx, lease, root, fence, request, offer, saved, owner) != nil || !authorized() {
		return nil, errWindowsRelayProtectedReset
	}
	return saved, nil
}

func deriveWindowsRelayProtectedResetHead(ctx context.Context, root string,
	request windowsRelayInstalledPlanRequest, offer windowsRelayResetOffer,
	generation, operation string, held ...*windowsRelayHostOperationLease) (windowsRelayDenyTransitionHead, error) {
	denied := windowsRelayDenyTransitionHead{}
	if ctx == nil || ctx.Err() != nil || !windowsRelayLaunchHex(generation, 64) ||
		!windowsRelayLaunchHex(operation, 64) {
		return denied, errWindowsRelayProtectedReset
	}
	plan, err := decodeWindowsRelayInstalledPlan(request, offer.Plan)
	if err != nil || offer.Mode != "new" || plan.RelayID == "" {
		return denied, errWindowsRelayProtectedReset
	}
	path := filepath.Join(root, "opt", "pawtalk-server", plan.Version, "pawtalk-server.exe")
	var digest [sha256.Size]byte
	count, err := hex.Decode(digest[:], []byte(plan.ServerSHA256))
	if err != nil || count != len(digest) {
		return denied, errWindowsRelayProtectedReset
	}
	image, err := openWindowsRelayVerifiedImage(path, digest)
	if err != nil {
		return denied, errWindowsRelayProtectedReset
	}
	defer image.Close()
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	mode := "relay-genesis-plan"
	args := []string{"serve", mode, plan.RelayID, generation, operation}
	var rowsRaw []byte
	if offer.ResetProtocol >= 4 && offer.ResetProtocol <= 6 {
		if len(held) != 1 || held[0] == nil || held[0].file == 0 || offer.PreviousHead == nil {
			return denied, errWindowsRelayProtectedReset
		}
		document, err := readWindowsRelayDenyPolicyDocument(held[0], plan.Project, plan.RelayID, plan.Generation)
		if err != nil {
			return denied, errWindowsRelayProtectedReset
		}
		defer clear(document.key[:])
		prior, valid := windowsRelayDenyPolicyHead(document.state["head"])
		rows, policyDigest, err := document.projectedRows(nil)
		if !valid || prior != *offer.PreviousHead || document.state["pending"] != nil || err != nil {
			return denied, errWindowsRelayProtectedReset
		}
		rowsRaw, err = json.Marshal(rows)
		if err != nil {
			return denied, errWindowsRelayProtectedReset
		}
		if offer.ResetProtocol == 4 {
			mode = "relay-preaccept-reset-plan"
		} else if offer.ResetProtocol == 6 {
			mode = "relay-successor-prekey-reset-plan"
		} else {
			mode = "relay-decision-reset-plan"
		}
		args = []string{"serve", mode, plan.RelayID, generation, operation, policyDigest}
	}
	command := exec.CommandContext(call, path, args...)
	if rowsRaw != nil {
		command.Stdin = bytes.NewReader(rowsRaw)
	}
	command.Dir = filepath.Dir(path)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	command.Stderr = io.Discard
	var output windowsRelayResetBoundedOutput
	command.Stdout = &output
	err = command.Run()
	encoded := output.Bytes()
	if err != nil || len(encoded) == 0 || call.Err() != nil ||
		rejectDuplicateJSON(encoded) != nil {
		return denied, errWindowsRelayProtectedReset
	}
	fields, err := windowsRelayPlanJSONObject(encoded)
	if err != nil || len(fields) != 3 || fields["revision"] == nil || fields["operation"] == nil ||
		fields["digest"] == nil || json.Unmarshal(encoded, &denied) != nil ||
		!denied.valid() || denied.Revision != 1 || denied.Operation != operation {
		return windowsRelayDenyTransitionHead{}, errWindowsRelayProtectedReset
	}
	return denied, nil
}
