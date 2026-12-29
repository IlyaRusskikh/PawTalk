//go:build windows

package main

import (
	"context"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type windowsRelayProtectedCompletionAction uint8

const (
	windowsRelayProtectedRunReset windowsRelayProtectedCompletionAction = iota + 1
	windowsRelayProtectedStartCommunity
	windowsRelayProtectedVerifyCommunity
)

// After a crash, a running Community is evidence to inspect, never a reason
// to run the destructive worker again. A recorded result is terminal too.
func windowsRelayProtectedCompletionStep(state svc.State, recorded bool) (windowsRelayProtectedCompletionAction, error) {
	switch state {
	case svc.Stopped:
		if recorded {
			return windowsRelayProtectedStartCommunity, nil
		}
		return windowsRelayProtectedRunReset, nil
	case svc.Running:
		return windowsRelayProtectedVerifyCommunity, nil
	default:
		return 0, errWindowsRelayProtectedReset
	}
}

func windowsRelayProtectedCommunityServiceState(root string) (svc.State, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, errWindowsRelayProtectedReset
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, errWindowsRelayProtectedReset
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	config, err := service.Config()
	if err != nil || verifyWindowsRelayServiceConfig(config, executable(), root) != nil {
		return 0, errWindowsRelayProtectedReset
	}
	status, err := service.Query()
	if err != nil || status.State == svc.Stopped && status.ProcessId != 0 ||
		status.State == svc.Running && status.ProcessId == 0 {
		return 0, errWindowsRelayProtectedReset
	}
	return status.State, nil
}

// This private SYSTEM operation intentionally has no RPC/TUI caller. The
// durable consent, Host floor and exact Community process are independently
// rechecked at every boundary. No result is published until Community passes
// its installed-byte identity and health gate.
func (owner *windowsRelayResidentOwner) completePreparedProtectedResetCommunity(ctx context.Context,
	proposal, operation string, authorized func() bool) error {
	if owner == nil || ctx == nil || ctx.Err() != nil || !windowsRelayLaunchHex(proposal, 64) ||
		!windowsRelayLaunchHex(operation, 64) || authorized == nil || !authorized() ||
		owner.requireInstalledStartAvailable(ctx) != nil {
		return errWindowsRelayProtectedReset
	}
	if _, err := localWindowsRelaySystem(); err != nil {
		return errWindowsRelayProtectedReset
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || !user.User.Sid.IsValid() {
		return errWindowsRelayProtectedReset
	}
	call, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	lease, err := acquireWindowsRelayHostOperationLock(call, owner.root)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	consent, err := readWindowsRelayPlanFileWithControlShare(filepath.Join(lease.control, "relay-reset-operation.json"),
		windowsRelayRetirementLimit, func(h windows.Handle) bool { return windowsRelayFloorKeySecurity(h, user.User.Sid, false) }, true)
	if err != nil {
		lease.close()
		return errWindowsRelayProtectedReset
	}
	record, err := readWindowsRelayProtectedResetRecordHeld(lease, user.User.Sid, consent, "00000000000000000000000000000000")
	if err != nil || record.Proposal != proposal || record.Head.Operation != operation {
		lease.close()
		return errWindowsRelayProtectedReset
	}
	recorded, err := windowsRelayProtectedResetRecordedHeld(lease, record.Project, record.RelayID,
		record.Generation, operation)
	if err != nil {
		lease.close()
		return errWindowsRelayProtectedReset
	}
	if lease.close() != nil {
		return errWindowsRelayProtectedReset
	}
	state, err := windowsRelayProtectedCommunityServiceState(owner.root)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	step, err := windowsRelayProtectedCompletionStep(state, recorded)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	if step == windowsRelayProtectedRunReset {
		phase, err := owner.drivePreparedProtectedReset(call, proposal, authorized)
		if err != nil || phase != windowsRelayProtectedResetCommitted {
			return errWindowsRelayProtectedReset
		}
		step = windowsRelayProtectedStartCommunity
	}
	if !authorized() || call.Err() != nil {
		return errWindowsRelayProtectedReset
	}
	marker, err := readWindowsRelayProtectedCommunityHandoff(owner.root, operation)
	if err != nil || marker.Proposal != proposal || marker.Project != record.Project ||
		marker.RelayID != record.RelayID || marker.Generation != record.Generation {
		return errWindowsRelayProtectedReset
	}
	if step == windowsRelayProtectedStartCommunity {
		if windowsCommunityStartPreflight(owner.root) != nil || !authorized() ||
			startWindowsRelayProtectedCommunity(owner.root, operation) != nil {
			return errWindowsRelayProtectedReset
		}
	}
	identity, err := windowsRelayProtectedCommunityIdentity(owner.root)
	if err != nil {
		return errWindowsRelayProtectedReset
	}
	return withWindowsRelayProtectedCommunityProcess(owner.root, func() error {
		if !authorized() || windowsRelayProtectedCommunityHealth(call, owner.root, operation, identity) != nil {
			return errWindowsRelayProtectedReset
		}
		lease, err := acquireWindowsRelayHostOperationLock(call, owner.root)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		defer lease.close()
		fresh, err := qualifyWindowsRelayProtectedResetFinishHeld(call, lease, owner.root, user.User.Sid, operation)
		if err != nil || fresh != marker || !authorized() {
			return errWindowsRelayProtectedReset
		}
		return recordWindowsRelayProtectedResetResultHeld(call, lease, fresh)
	})
}
