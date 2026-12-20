//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayCapacityReadyRetirement = errors.New("Windows Relay READY retirement is unavailable")

// A READY Server service has no SCM recovery actions. When its exact old
// process has exited, the resident Host can close that epoch before starting
// a successor. This path does not infer a grant from a stopped service: C,
// the protected process epoch and SCM registration must all agree.
func (owner *windowsRelayResidentOwner) recoverReadyStoppedSCM(ctx context.Context) error {
	if owner == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(1)
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", owner.root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_START)
	if err != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	owner.readyRecoveryStage.Store(2)
	status, err := service.Query()
	if err != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	if status.ProcessId != 0 {
		return nil // An active or ambiguous SCM process is never retired here.
	}
	owner.readyRecoveryStage.Store(3)
	if failure := windowsRelayCapacityReadySCMFailure(service, executable(), owner.root, 0); failure != 0 {
		owner.readyRecoveryStage.Store(30 + failure)
		return nil // Unverified SCM registration never authorizes an automatic restart.
	}
	owner.readyRecoveryStage.Store(4)
	if windowsCommunityStartPreflight(owner.root) != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(5)
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	commandRoot, ok := windowsRelayCapacityProtectedRoot(control, windowsRelayCapacityCommandRoot)
	if !ok {
		return errWindowsRelayCapacityReadyRetirement
	}
	if _, err := os.Lstat(commandRoot); errors.Is(err, os.ErrNotExist) {
		return nil // First installation has no Relay command epoch.
	} else if err != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(6)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return errWindowsRelayCapacityReadyRetirement
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(7)
	rebound, err := readWindowsRelayCapacityRuntimeRebound(lease.control, user.User.Sid)
	if err != nil {
		lease.close()
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(8)
	identity, err := openWindowsRelayCapacityHostIdentity(lease.control, rebound.Activation.Project, user.User.Sid)
	if err != nil {
		lease.close()
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(9)
	journal, err := openWindowsRelayCapacityCommandJournal(lease.control, identity, user.User.Sid)
	if err != nil {
		lease.close()
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(10)
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		lease.close()
		return errWindowsRelayCapacityReadyRetirement
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	if phase != "OPEN_CONFIRMED" && phase != "RETIRE_INTENT" && phase != "RETIRED" {
		lease.close()
		return nil
	}
	owner.readyRecoveryStage.Store(11)
	epoch := windowsRelayCapacityEpochFromRecord(last)
	verified := func() bool {
		return ctx.Err() == nil && owner.life.Err() == nil &&
			verifyWindowsRelayCapacityReadySCM(service, executable(), owner.root, 0) &&
			windowsRelayCapacityOldEpochExited(last)
	}
	if !verified() {
		lease.close()
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(12)
	if phase == "OPEN_CONFIRMED" {
		last, err = journal.appendRetirementLocked(lease, "RETIRE_INTENT", epoch, verified)
		if err != nil {
			lease.close()
			return errWindowsRelayCapacityReadyRetirement
		}
		phase = windowsRelayCapacityRecordString(last, "phase")
	}
	if phase == "RETIRE_INTENT" {
		last, err = journal.appendRetirementLocked(lease, "RETIRED", epoch, verified)
		if err != nil {
			lease.close()
			return errWindowsRelayCapacityReadyRetirement
		}
	}
	owner.readyRecoveryStage.Store(14)
	// Consume the exact retired epoch before SCM can start a successor. A
	// failed Start or a successor that exits must not trigger another start.
	if writeWindowsRelayReadyStartIntent(lease, user.User.Sid, identity.record, last) != nil {
		lease.close()
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(15)
	lease.close()
	if ctx.Err() != nil || owner.life.Err() != nil ||
		!verifyWindowsRelayCapacityReadySCM(service, executable(), owner.root, 0) ||
		!windowsRelayCapacityOldEpochExited(last) || windowsCommunityStartPreflight(owner.root) != nil ||
		service.Start() != nil {
		return errWindowsRelayCapacityReadyRetirement
	}
	owner.readyRecoveryStage.Store(16)
	return nil
}
