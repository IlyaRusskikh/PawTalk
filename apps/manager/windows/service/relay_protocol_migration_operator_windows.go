//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// The Server service must already be stopped by the operator. This operation
// cannot start it and does not change Community state. The Host's enrolled
// launch fence stays held across every worker and F/policy transition.
func (owner *windowsRelayResidentOwner) migrateStoppedRelayProtocolNative(ctx context.Context,
	kind windowsRelayMigrationKind, authorized func() bool) (windowsRelayAuthorityHead, error) {
	var denied windowsRelayAuthorityHead
	if owner == nil || ctx == nil || ctx.Err() != nil || authorized == nil || !authorized() {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	ownerToken, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || ownerToken == nil || !ownerToken.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return denied, errWindowsRelayProtocolMigrationDrive
	}
	call, cancel := context.WithTimeout(ctx, 210*time.Second)
	defer cancel()
	var result windowsRelayAuthorityHead
	err = withStoppedWindowsRelayRecovery(call, owner.root, system, func(fence windows.Handle) error {
		stopped, closeVerifier, err := openWindowsRelayProtectedResetStoppedVerifier(owner.root, fence)
		if err != nil {
			return errWindowsRelayProtocolMigrationDrive
		}
		defer closeVerifier()
		verifyStopped := func() error {
			if call.Err() != nil || !authorized() || stopped() != nil {
				return errWindowsRelayProtocolMigrationDrive
			}
			return nil
		}
		plan, err := owner.inspectStoppedMigrationInstalledPlan(call, verifyStopped)
		if err != nil {
			return errWindowsRelayProtocolMigrationDrive
		}
		pins, err := pinWindowsRelayInstalledStartMode(plan,
			windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity, true)
		if err != nil {
			return errWindowsRelayProtocolMigrationDrive
		}
		defer pins.close()
		if verifyStopped() != nil {
			return errWindowsRelayProtocolMigrationDrive
		}
		lease, err := acquireWindowsRelayHostOperationLock(call, owner.root)
		if err != nil {
			return errWindowsRelayProtocolMigrationDrive
		}
		defer lease.close()
		dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control,
			windowsRelayFloorControlSecurity)
		if err != nil {
			return errWindowsRelayProtocolMigrationDrive
		}
		defer dir.close()
		result, err = driveWindowsRelayProtocolMigrationHeld(call, owner.root,
			lease, dir, plan, pins, verifyStopped, ownerToken.User.Sid, kind,
			runWindowsRelayStoppedMigrationVerifyHead)
		return err
	})
	if err != nil || call.Err() != nil {
		return denied, errors.Join(errWindowsRelayProtocolMigrationDrive, err, call.Err())
	}
	return result, nil
}

func (owner *windowsRelayResidentOwner) migrateStoppedRelayProtocolResult(ctx context.Context,
	kind windowsRelayMigrationKind, authorized func() bool) []byte {
	head, err := owner.migrateStoppedRelayProtocolNative(ctx, kind, authorized)
	if err != nil {
		return nil
	}
	result, err := json.Marshal(struct {
		Status   string                    `json:"status"`
		Protocol string                    `json:"protocol"`
		Head     windowsRelayAuthorityHead `json:"head"`
	}{Status: "migrated-closed", Protocol: string(kind), Head: head})
	if err != nil {
		return nil
	}
	return result
}
