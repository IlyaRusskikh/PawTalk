//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// Private F7 launch candidate. It has no operator or production route. The
// ordinary inspector and installed launch remain hard-closed for protocol 7
// until the Server/Host proof and installed SCM gates have passed.
func (owner *windowsRelayResidentOwner) startInstalledV2PhysicalCandidate(ctx context.Context,
	policy *windowsRelayInstalledLaunchPolicy, capacityKey [32]byte,
	authorized func() bool) error {
	if owner == nil || ctx == nil || ctx.Err() != nil || policy == nil ||
		capacityKey == [32]byte{} || authorized == nil || !authorized() ||
		owner.requireInstalledStartAvailable(ctx) != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	service, err := windowsRelayParkServiceSID(owner.root)
	if err != nil {
		return errWindowsRelayV2BudgetPolicy
	}
	call, cancel := context.WithTimeout(ctx, 210*time.Second)
	defer cancel()
	return withStoppedWindowsRelayRecovery(call, owner.root, system, func(fence windows.Handle) error {
		stopped, closeStopped, err := openWindowsRelayProtectedResetStoppedVerifier(owner.root, fence)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		defer closeStopped()
		verifyStopped := func() error {
			if call.Err() != nil || owner.life.Err() != nil || !authorized() || stopped() != nil {
				return errWindowsRelayV2BudgetPolicy
			}
			return nil
		}
		installed, err := owner.inspectStoppedMigrationInstalledPlan(call, verifyStopped)
		if err != nil || !validWindowsRelayInstalledStartSnapshot(owner.root, installed) ||
			!installed.native || verifyStopped() != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		registration, err := acquireWindowsRelayRegistration(call, owner.root)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		var pins *windowsRelayInstalledStartPins
		releaseStartup := sync.OnceValue(func() error {
			if pins != nil {
				pins.close()
			}
			return registration.close()
		})
		handedOff := false
		defer func() {
			if !handedOff {
				_ = releaseStartup()
			}
		}()
		pins, err = pinWindowsRelayInstalledStartMode(installed,
			windowsRelayRegistrationAnchorSecurity, windowsRelayPlanDataOwnerSecurity, true)
		if err != nil || verifyStopped() != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		lease, err := acquireWindowsRelayHostOperationLock(call, owner.root)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		defer lease.close()
		dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control,
			windowsRelayFloorControlSecurity)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		defer dir.close()
		// The stopped verifier is used only before the first park. The
		// physical helper checks the exact pinned parked source thereafter.
		live, err := prepareWindowsRelayV2PhysicalLaunchHeld(call, owner.root,
			lease, dir, installed, policy, pins, capacityKey, system, service, fence)
		if err != nil {
			return errWindowsRelayV2BudgetPolicy
		}
		live.releaseStartup = releaseStartup
		if !authorized() || call.Err() != nil || owner.life.Err() != nil {
			live.releaseCapabilities()
			return errWindowsRelayV2BudgetPolicy
		}
		owner.mu.Lock()
		defer owner.mu.Unlock()
		if owner.requireInstalledStartAvailableLocked(call) != nil || !authorized() ||
			!live.parked.alive() || !windowsRelayRetirementFence(owner.root, fence) {
			live.releaseCapabilities()
			return errWindowsRelayV2BudgetPolicy
		}
		var id [windowsRelayResidentID]byte
		if _, err := hex.Decode(id[:], []byte(installed.binding.RuntimeID)); err != nil {
			live.releaseCapabilities()
			return errWindowsRelayV2BudgetPolicy
		}
		launch, err := startWindowsRelayManagedLaunchPreverified(owner.life, live)
		if err != nil || launch == nil {
			live.releaseCapabilities()
			return errors.Join(errWindowsRelayV2BudgetPolicy, err)
		}
		owner.run = &windowsRelayResidentRun{id: id, launch: launch}
		handedOff = true
		return nil
	})
}
