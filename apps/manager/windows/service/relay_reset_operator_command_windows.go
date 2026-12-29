//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// A reset decision is always tied to the exact protected Host proposal. A
// continuation additionally names the durable operation created by that
// decision; neither value is inferred from the current UI state.
type windowsRelayProtectedResetCommand struct {
	Action    string `json:"action"`
	Proposal  string `json:"proposal"`
	Operation string `json:"operation"`
}

func parseWindowsRelayProtectedResetCommand(raw string) (windowsRelayProtectedResetCommand, bool) {
	var command windowsRelayProtectedResetCommand
	if len(raw) == 0 || len(raw) > windowsRelayOperatorCommandLimit ||
		!windowsRelayResetExactObject([]byte(raw), "action", "proposal", "operation") ||
		json.Unmarshal([]byte(raw), &command) != nil ||
		!windowsRelayLaunchHex(command.Proposal, 64) {
		return windowsRelayProtectedResetCommand{}, false
	}
	canonical, err := json.Marshal(command)
	if err != nil || string(canonical) != raw {
		return windowsRelayProtectedResetCommand{}, false
	}
	switch command.Action {
	case "confirm":
		return command, command.Operation == ""
	case "continue":
		return command, windowsRelayLaunchHex(command.Operation, 64)
	default:
		return windowsRelayProtectedResetCommand{}, false
	}
}

type windowsRelayProtectedResetReply struct {
	Status     string `json:"status"`
	Proposal   string `json:"proposal"`
	Operation  string `json:"operation"`
	Generation string `json:"generation"`
}

func (owner *windowsRelayResidentOwner) inspectProtectedResetProgress(ctx context.Context) []byte {
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return nil
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || !user.User.Sid.IsValid() {
		return nil
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil
	}
	defer lease.close()
	consent, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-reset-operation.json"),
		windowsRelayRetirementLimit, func(h windows.Handle) bool { return windowsRelayFloorKeySecurity(h, user.User.Sid, false) }, true)
	if errors.Is(err, os.ErrNotExist) {
		return []byte(`{"status":"none"}`)
	}
	if err != nil {
		return nil
	}
	record, err := readWindowsRelayProtectedResetRecordHeld(lease, user.User.Sid, consent, "00000000000000000000000000000000")
	if err != nil {
		return nil
	}
	recorded, err := windowsRelayProtectedResetRecordedHeld(lease, record.Project, record.RelayID,
		record.Generation, record.Head.Operation)
	if err != nil {
		return nil
	}
	status := "pending"
	if recorded {
		status = "completed"
	}
	encoded, err := json.Marshal(windowsRelayProtectedResetReply{Status: status, Proposal: record.Proposal,
		Operation: record.Head.Operation, Generation: record.Generation})
	if err != nil || ctx.Err() != nil {
		return nil
	}
	return encoded
}

func (owner *windowsRelayResidentOwner) handleProtectedResetCommand(ctx context.Context, raw string,
	authorized func() bool) []byte {
	command, ok := parseWindowsRelayProtectedResetCommand(raw)
	if !ok || ctx == nil || ctx.Err() != nil || authorized == nil || !authorized() {
		return nil
	}
	var operation string
	if command.Action == "confirm" {
		consent, err := owner.prepareProtectedResetDecision(ctx, command.Proposal, authorized)
		if err != nil {
			return nil
		}
		var decision windowsRelayResetConsent
		if json.Unmarshal(consent, &decision) != nil || decision.WindowsConsent.Proposal != command.Proposal ||
			!windowsRelayLaunchHex(decision.Head.Operation, 64) ||
			!windowsRelayLaunchHex(decision.Generation, 64) {
			return nil
		}
		operation = decision.Head.Operation
	} else {
		operation = command.Operation
	}
	generation, _, err := owner.observeProtectedResetDecision(ctx, command.Proposal, operation)
	if err != nil || !authorized() {
		return nil
	}
	// A failed or ambiguous completion never receives a success response. The
	// durable decision remains available for an exact explicit continuation.
	completion := owner.completePreparedProtectedResetCommunity(ctx, command.Proposal, operation, authorized)
	observedGeneration, recorded, err := owner.observeProtectedResetDecision(ctx, command.Proposal, operation)
	if err != nil || observedGeneration != generation || !authorized() || ctx.Err() != nil {
		return nil
	}
	if completion != nil || !recorded {
		result, _ := json.Marshal(windowsRelayProtectedResetReply{Status: "pending", Proposal: command.Proposal,
			Operation: operation, Generation: generation})
		return result
	}
	result, _ := json.Marshal(windowsRelayProtectedResetReply{Status: "completed", Proposal: command.Proposal,
		Operation: operation, Generation: generation})
	return result
}

func (owner *windowsRelayResidentOwner) observeProtectedResetDecision(ctx context.Context,
	proposal, operation string) (string, bool, error) {
	if owner == nil || ctx == nil || ctx.Err() != nil || !windowsRelayLaunchHex(proposal, 64) ||
		!windowsRelayLaunchHex(operation, 64) {
		return "", false, errWindowsRelayProtectedReset
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || !user.User.Sid.IsValid() {
		return "", false, errWindowsRelayProtectedReset
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return "", false, errWindowsRelayProtectedReset
	}
	defer lease.close()
	consent, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-reset-operation.json"),
		windowsRelayRetirementLimit, func(h windows.Handle) bool { return windowsRelayFloorKeySecurity(h, user.User.Sid, false) }, true)
	if err != nil {
		return "", false, errWindowsRelayProtectedReset
	}
	record, err := readWindowsRelayProtectedResetRecordHeld(lease, user.User.Sid, consent, "00000000000000000000000000000000")
	if err != nil || record.Proposal != proposal || record.Head.Operation != operation {
		return "", false, errWindowsRelayProtectedReset
	}
	recorded, err := windowsRelayProtectedResetRecordedHeld(lease, record.Project, record.RelayID,
		record.Generation, operation)
	if err != nil {
		return "", false, errWindowsRelayProtectedReset
	}
	return record.Generation, recorded, nil
}
