package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// A signed historical edge identifies a holder but does not authorize a new
// route. This read-only basis is usable only under a separately verified,
// current Host authority head. It never issues a bearer or reserves quota.
func readCurrentFriendDecisionV7LeaseBasis(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, current relaypolicy.FriendDecisionHead,
	originalRaw, genesisRaw json.RawMessage,
	holderID, clientNonce string, now time.Time,
) (relayFriendDecisionV7LeaseHolder, int64, error) {
	var denied relayFriendDecisionV7LeaseHolder
	if tx == nil || ctx.Err() != nil || now.IsZero() || !validHexID(holderID, 64) ||
		!validHexID(clientNonce, 64) ||
		current.Phase != "ACTIVE" {
		return denied, 0, errRelaySessionDenied
	}
	var submitted relayFriendRequestCommitment
	if json.Unmarshal(originalRaw, &submitted) != nil {
		return denied, 0, errRelaySessionDenied
	}
	original, _, err := verifyRelayFriendRequestCommitment(originalRaw, scope,
		current.RequesterID, current.RecipientID, submitted.RecipientDeviceID,
		current.RequestID, submitted.ExpiresAtMS)
	if err != nil || original.RequestDigest != current.RequestDigest ||
		original.ExpiresAtMS <= now.UnixMilli() {
		return denied, 0, errRelaySessionDenied
	}
	holders, err := readVerifiedFriendDecisionV7Holders(ctx, tx, scope, current, original, genesisRaw)
	if err != nil {
		return denied, 0, errRelaySessionDenied
	}
	index := slices.IndexFunc(holders, func(item friendEventFenceHolder) bool { return item.DeviceID == holderID })
	if index < 0 {
		return denied, 0, errRelaySessionDenied
	}
	identity, grantID, holderUntil, err := currentFriendDecisionV7HolderIdentity(ctx, tx, scope,
		holders[index], current.RecipientID, now)
	if err != nil {
		return denied, 0, errRelaySessionDenied
	}
	requesterDevice, requesterGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx, scope,
		current.RequesterID, current.RequestID, current.RecipientID)
	if err != nil {
		return denied, 0, errRelaySessionDenied
	}
	requesterRoster, err := loadRelayRoster(ctx, tx, scope, current.RequesterID)
	if err != nil || requesterRoster.quarantined || requesterRoster.proof.Record.ExpiresMS <= now.UnixMilli() ||
		!slices.ContainsFunc(requesterRoster.proof.Record.Devices,
			func(device relayRosterDevice) bool { return device.DeviceID == requesterDevice }) {
		return denied, 0, errRelaySessionDenied
	}
	requesterUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(),
		current.RequesterID, requesterGrant)
	if err != nil || requesterUntil <= now.UnixMilli() {
		return denied, 0, errRelaySessionDenied
	}
	until := min(holderUntil, requesterUntil, requesterRoster.proof.Record.ExpiresMS, original.ExpiresAtMS)
	if until <= now.UnixMilli() {
		return denied, 0, errRelaySessionDenied
	}
	grantCommitment, err := friendDecisionV7GrantCommitment(grantID, holderID, clientNonce)
	if err != nil {
		return denied, 0, errRelaySessionDenied
	}
	return relayFriendDecisionV7LeaseHolder{DeviceID: holders[index].DeviceID,
		DeviceKey: holders[index].DeviceKey, RosterHead: identity.RosterHead,
		SignalPublicKey: identity.SignalPublicKey, GrantCommitment: grantCommitment}, until, nil
}

func friendDecisionV7GrantCommitment(grantID, holderID, clientNonce string) (string, error) {
	if !validHexID(grantID, 64) || !validHexID(holderID, 64) || !validHexID(clientNonce, 64) {
		return "", errRelaySessionDenied
	}
	frame, err := signatureFrame("pawtalk-friend-decision-holder-grant-commitment-v1",
		grantID, holderID, clientNonce)
	if err != nil {
		return "", errRelaySessionDenied
	}
	digest := sha256.Sum256(frame)
	return hex.EncodeToString(digest[:]), nil
}
