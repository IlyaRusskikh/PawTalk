//go:build windows

package main

import (
	"context"
	"os/exec"

	"golang.org/x/sys/windows"
)

// Private service entry. The elevated operator callback must be bound to the
// authenticated pipe request; there is deliberately no RPC or TUI action yet.
// A successful return means only that consent is durable. It does not start a
// reset, retire payloads, or open Relay.
func (owner *windowsRelayResidentOwner) prepareProtectedResetDecision(ctx context.Context,
	confirmedProposal string, authorized func() bool) ([]byte, error) {
	if owner == nil || ctx == nil || ctx.Err() != nil || authorized == nil || !authorized() ||
		owner.requireInstalledStartAvailable(ctx) != nil {
		return nil, errWindowsRelayProtectedReset
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsValid() {
		return nil, errWindowsRelayProtectedReset
	}
	var durable []byte
	err = withInstalledWindowsRelayResetChild(ctx, owner.root, false, func(root string, fence windows.Handle, command *exec.Cmd) error {
		if !authorized() || ctx.Err() != nil {
			return errWindowsRelayProtectedReset
		}
		request, err := newWindowsRelayInstalledPlanRequest(root)
		if err != nil {
			return err
		}
		var selected windowsRelayResetOffer
		_, err = exchangeWindowsRelayResetProposal(command, request, func(offer windowsRelayResetOffer) error {
			if qualifyWindowsRelayResetOffer(request, offer, windowsRelayRegistrationAnchorSecurity,
				windowsRelayPlanDataOwnerSecurity) != nil {
				return errWindowsRelayProtectedReset
			}
			selected = offer
			return nil
		})
		if err != nil {
			return err
		}
		lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
		if err != nil {
			return errWindowsRelayProtectedReset
		}
		defer lease.close()
		durable, err = prepareWindowsRelayProtectedResetConsentHeld(ctx, lease, root, fence, request, selected,
			confirmedProposal, user.User.Sid, authorized)
		return err
	})
	if err != nil || !authorized() || ctx.Err() != nil || owner.requireInstalledStartAvailable(ctx) != nil {
		return nil, errWindowsRelayProtectedReset
	}
	return durable, nil
}
