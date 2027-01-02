package main

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// A historical locator is never a route. This helper may be used only inside
// a current Host authority transaction after verifying the original submit
// session/grant. It checks that the exact historical device is still in the
// current signed roster, that the profile has a current unique grant, and that
// the device published a current signed Signal identity. It issues no bearer.
func currentFriendDecisionV7HolderIdentity(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, holder friendEventFenceHolder,
	profileID string, now time.Time,
) (relaySignalIdentityProof, string, int64, error) {
	var denied relaySignalIdentityProof
	if tx == nil || ctx.Err() != nil || !validHexID(profileID, 64) ||
		!validHexID(holder.DeviceID, 64) || now.IsZero() {
		return denied, "", 0, errRelaySessionDenied
	}
	roster, err := loadRelayRoster(ctx, tx, scope, profileID)
	if err != nil || roster.quarantined || roster.proof.Record.ExpiresMS <= now.UnixMilli() ||
		!slices.ContainsFunc(roster.proof.Record.Devices,
			func(device relayRosterDevice) bool {
				return device.DeviceID == holder.DeviceID && device.DeviceKey == holder.DeviceKey
			}) {
		return denied, "", 0, errRelaySessionDenied
	}
	grant, expiry, err := relaypolicy.UniqueActiveGrant(ctx, tx, now.UnixMilli(), profileID)
	if err != nil || expiry <= now.UnixMilli() {
		return denied, "", 0, errRelaySessionDenied
	}
	identity, err := readRelaySignalIdentity(ctx, tx, scope, profileID, holder.DeviceID)
	if err != nil || identity.RosterHead != roster.head ||
		verifyRelaySignalIdentity(identity, roster, now) != nil {
		return denied, "", 0, errRelaySessionDenied
	}
	return identity, grant, min(expiry, roster.proof.Record.ExpiresMS), nil
}
