//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"errors"

	"pawtalk/manager-host/relayfloor"
)

var errWindowsRelayFloorInspection = errors.New("Windows Relay Host floor inspection was rejected")

// Protocol 8 may be installed while the F7 public route and installed native
// acceptance are incomplete. Its Host evidence is readable, but startup stays
// closed until a separately qualified launch contract is enabled.
const windowsRelayF7LeaseMarkerStartupQualified = false

type windowsRelayNativeFloorView struct {
	floor   relayfloor.Floor
	rawHash [sha256.Size]byte
}

// Read-only inspection observes one authenticated F under both legacy and
// native writer fences. A pending native INTENT is recovery, not an authority
// to open Relay. The returned value is a snapshot, not a launch permit.
func inspectWindowsRelayNativeHostFloor(ctx context.Context, selectedRoot string) (windowsRelayNativeFloorView, error) {
	denied := windowsRelayNativeFloorView{}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, selectedRoot)
	if err != nil {
		return denied, errors.Join(errWindowsRelayFloorInspection, err)
	}
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return denied, errors.Join(errWindowsRelayFloorInspection, err)
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(selectedRoot)
	if err != nil || ctx.Err() != nil {
		return denied, errors.Join(errWindowsRelayFloorInspection, err, ctx.Err())
	}
	view, err := qualifyWindowsRelayNativeFloorSnapshot(snapshot)
	if err != nil || verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, selectedRoot,
		snapshot, view.floor) != nil ||
		view.floor.MinimumProtocol == 7 && !windowsRelayV2BudgetStartupQualified ||
		view.floor.MinimumProtocol == 8 && !windowsRelayF7LeaseMarkerStartupQualified {
		return denied, errWindowsRelayFloorInspection
	}
	return view, nil
}

func qualifyWindowsRelayNativeFloorSnapshot(snapshot windowsRelayFloorSnapshot) (windowsRelayNativeFloorView, error) {
	denied := windowsRelayNativeFloorView{}
	if snapshot.state != windowsRelayFloorClean {
		return denied, errWindowsRelayFloorInspection
	}
	floor, err := relayfloor.Decode(snapshot.raw)
	if err != nil {
		return denied, errors.Join(errWindowsRelayFloorInspection, err)
	}
	return windowsRelayNativeFloorView{floor: floor, rawHash: sha256.Sum256(snapshot.raw)}, nil
}
