//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"pawtalk/manager-host/relayfloor"
)

// Recheck the SCM service as well as the inherited NTFS launch fence. An
// independently started Server process cannot be treated as a stopped room.
func openWindowsRelayProtectedResetStoppedVerifier(root string, fence windows.Handle) (func() error, func(), error) {
	if !windowsRelayRetirementFence(root, fence) {
		return nil, nil, errWindowsRelayProtectedReset
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, errWindowsRelayProtectedReset
	}
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		windows.CloseServiceHandle(scm)
		return nil, nil, errWindowsRelayProtectedReset
	}
	service := &mgr.Service{Name: name, Handle: handle}
	close := func() { service.Close(); windows.CloseServiceHandle(scm) }
	verify := func() error {
		if !windowsRelayRetirementFence(root, fence) {
			return errWindowsRelayProtectedReset
		}
		if _, err := stoppedWindowsRelayParkConfig(service, executable(), root); err != nil {
			return errWindowsRelayProtectedReset
		}
		return nil
	}
	if verify() != nil {
		close()
		return nil, nil, errWindowsRelayProtectedReset
	}
	return verify, close, nil
}

// This private transaction begins only after prepareProtectedResetDecision
// has durably saved the exact operator consent and protected scope. It has no
// UI/RPC caller. A separate installed SYSTEM qualification and Community
// handoff are required before any public mutating route can invoke it.
func (owner *windowsRelayResidentOwner) drivePreparedProtectedReset(ctx context.Context,
	confirmedProposal string, authorized func() bool) (windowsRelayProtectedResetPhase, error) {
	if owner == nil || ctx == nil || ctx.Err() != nil || !windowsRelayLaunchHex(confirmedProposal, 64) ||
		authorized == nil || !authorized() || owner.requireInstalledStartAvailable(ctx) != nil {
		return 0, errWindowsRelayProtectedReset
	}
	system, err := localWindowsRelaySystem()
	if err != nil {
		return 0, errWindowsRelayProtectedReset
	}
	ownerSID, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || ownerSID == nil || !ownerSID.User.Sid.IsValid() {
		return 0, errWindowsRelayProtectedReset
	}
	operationCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	var result windowsRelayProtectedResetPhase
	err = withStoppedWindowsRelayRecovery(operationCtx, owner.root, system, func(fence windows.Handle) error {
		lease, err := acquireWindowsRelayHostOperationLock(operationCtx, owner.root)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		defer lease.close()
		var runtime [16]byte
		if _, err := rand.Read(runtime[:]); err != nil || runtime == [16]byte{} {
			return errWindowsRelayProtectedReset
		}
		runtimeID := hex.EncodeToString(runtime[:])
		scope, retirementScope, serverDigest, phase, err := qualifyWindowsRelayProtectedResetResumeHeld(
			operationCtx, lease, owner.root, fence, ownerSID.User.Sid, runtimeID)
		if err != nil || scope.Proposal != confirmedProposal || !authorized() {
			return errWindowsRelayProtectedReset
		}
		// A confirmed result is a terminal boundary. A crash after Community
		// starts must never rerun retirement or the reset worker.
		if complete, readErr := windowsRelayProtectedResetRecordedHeld(lease, scope.Project, scope.RelayID,
			scope.Generation, scope.Head.Operation); readErr != nil || complete {
			return errWindowsRelayProtectedReset
		}
		consentPath := filepath.Join(lease.control, "relay-reset-operation.json")
		journalACL := func(handle windows.Handle) bool {
			return windowsRelayFloorKeySecurity(handle, ownerSID.User.Sid, false)
		}
		consentRaw, err := readWindowsRelayPlanFileWithControlShare(consentPath, windowsRelayRetirementLimit, journalACL, true)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		record, err := readWindowsRelayProtectedResetRecordHeld(lease, ownerSID.User.Sid, consentRaw, runtimeID)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		plan, err := decodeWindowsRelayInstalledPlan(record.Request, record.Offer.Plan)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		verifyStopped, closeStopped, err := openWindowsRelayProtectedResetStoppedVerifier(owner.root, fence)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		defer closeStopped()
		verifyConsent := func(candidate windowsRelayProtectedResetScope) error {
			if candidate != scope || !authorized() || operationCtx.Err() != nil || verifyStopped() != nil {
				return errWindowsRelayProtectedReset
			}
			current, err := readWindowsRelayPlanFileWithControlShare(consentPath, windowsRelayRetirementLimit, journalACL, true)
			if err != nil || !bytes.Equal(current, consentRaw) {
				return errWindowsRelayProtectedReset
			}
			currentRecord, err := readWindowsRelayProtectedResetRecordHeld(lease, ownerSID.User.Sid, current, runtimeID)
			if err != nil || !reflect.DeepEqual(currentRecord, record) {
				return errWindowsRelayProtectedReset
			}
			return nil
		}
		if verifyConsent(scope) != nil {
			return errWindowsRelayProtectedReset
		}
		if phase == windowsRelayProtectedResetPrepared {
			if advanceWindowsRelayProtectedResetHeld(operationCtx, lease, owner.root, ownerSID.User.Sid, scope,
				relayfloor.StageReset, verifyStopped, verifyConsent, nil) != nil {
				return errWindowsRelayProtectedReset
			}
			phase = windowsRelayProtectedResetReady
		}
		if phase != windowsRelayProtectedResetReady && phase != windowsRelayProtectedResetIssued &&
			phase != windowsRelayProtectedResetCommitPending &&
			phase != windowsRelayProtectedResetCommitted {
			return errWindowsRelayProtectedReset
		}
		attributes, err := windowsRelayCapacityOwnerSecurity(ownerSID.User.Sid, false)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		access := windowsRelayRetirementAccess{control: windowsRelayFloorControlSecurity,
			room: windowsRelayPlanDataOwnerSecurity, journal: journalACL,
			journalSecurity: attributes.SecurityDescriptor}
		retirement, err := openWindowsRelayPayloadRetirement(owner.root, fence, retirementScope,
			func() error { return verifyConsent(scope) }, access)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		defer retirement.close()
		retirementDigest, err := retirement.retire(operationCtx)
		if err != nil || !windowsRelayLaunchHex(retirementDigest, 64) {
			return errWindowsRelayProtectedReset
		}
		verifyRetirement := func() error {
			fresh, err := retirement.verify(operationCtx)
			if err != nil || fresh != retirementDigest {
				return errWindowsRelayProtectedReset
			}
			return nil
		}
		finishHandoff := func() error {
			if verifyRetirement() != nil || verifyConsent(scope) != nil {
				return errWindowsRelayProtectedReset
			}
			retirement.close()
			if publishWindowsRelayProtectedCommunityHandoffHeld(operationCtx, lease, owner.root, fence,
				ownerSID.User.Sid, runtimeID, scope, retirementDigest) != nil {
				return errWindowsRelayProtectedReset
			}
			result = windowsRelayProtectedResetCommitted
			return nil
		}
		if phase == windowsRelayProtectedResetCommitPending {
			// A clean committed F proves an earlier authenticated seeded receipt.
			// It is sufficient to finish only the exact pending protected policy;
			// it grants no new Server exchange or access to the old generation.
			verifyCommitted := func() error {
				if verifyRetirement() != nil || verifyConsent(scope) != nil {
					return errWindowsRelayProtectedReset
				}
				dir, err := openWindowsRelayFloorDirectoryExistingProtected(lease.control, windowsRelayFloorControlSecurity)
				if err != nil {
					return errWindowsRelayProtectedReset
				}
				defer dir.close()
				checkpoint, err := dir.readHostVerifiedSnapshot(owner.root)
				if err != nil || checkpoint.state != windowsRelayFloorClean {
					return errWindowsRelayProtectedReset
				}
				floor, err := relayfloor.Decode(checkpoint.raw)
				if err != nil || floor.Authority.Generation != scope.Generation ||
					!scope.matchesFloor(&floor, relayfloor.CommitReset) {
					return errWindowsRelayProtectedReset
				}
				return nil
			}
			if verifyCommitted() != nil || advanceWindowsRelayProtectedResetHeld(operationCtx, lease, owner.root,
				ownerSID.User.Sid, scope, relayfloor.CommitReset, verifyStopped, verifyConsent, verifyCommitted) != nil {
				return errWindowsRelayProtectedReset
			}
			if verifyCommitted() != nil {
				return errWindowsRelayProtectedReset
			}
			return finishHandoff()
		}
		if phase == windowsRelayProtectedResetCommitted {
			// No second Server writer is needed. A separate exact installed-state
			// and Community handoff must still finish before reporting success.
			return finishHandoff()
		}
		bootstrap, secret, err := newWindowsRelayProtectedResetBootstrap(scope, retirementScope.RestoreOperation, retirementDigest)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		defer clear(secret[:])
		encoded, err := encodeWindowsRelayProtectedResetBootstrap(bootstrap)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		room := filepath.Join(owner.root, "var", "lib", "pawtalk-data", retirementScope.Volume)
		err = withVerifiedWindowsRelayProtectedResetServerPeer(operationCtx, owner.root, room, plan.Version,
			plan.InstalledSHA256, serverDigest, fence, retirement.room, func(input io.Writer, output io.Reader) error {
				if verifyConsent(scope) != nil || verifyRetirement() != nil ||
					writeWindowsRelayProtectedResetLineContext(operationCtx, input, encoded) != nil {
					return errWindowsRelayProtectedReset
				}
				return driveWindowsRelayProtectedResetPeerHeld(operationCtx, lease, owner.root, ownerSID.User.Sid,
					scope, secret, bootstrap.Nonce, retirementScope.RestoreOperation, retirementDigest,
					input, output, verifyStopped, verifyConsent, verifyRetirement)
			})
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		return finishHandoff()
	})
	if err != nil || !authorized() || operationCtx.Err() != nil {
		return 0, errors.Join(errWindowsRelayProtectedReset, err)
	}
	return result, nil
}
