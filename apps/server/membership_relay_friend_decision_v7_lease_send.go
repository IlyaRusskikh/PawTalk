package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Resolve an exact marked bearer under the current Host-fenced writer. The
// original lease head was necessarily advanced by capability issuance, so it
// proves issuance rather than current permission. Current decision, full
// lineage, submit grant, holder roster/Signal and Host capacity are all read
// anew. This function neither reveals event kind nor publishes ciphertext.
func currentFriendDecisionV7MarkedSendLimits(ctx context.Context, tx *sql.Tx,
	authority relayAuthorityDatabase, scope relayCommunityAuthorityScope,
	hostKey ed25519.PublicKey, session relayResolvedSession,
	input relayOpaqueFriendSubmission, now time.Time,
	approved relaypolicy.OpaqueFriendLimits) (relaypolicy.OpaqueFriendLimits, error) {
	var denied relaypolicy.OpaqueFriendLimits
	if ctx == nil || ctx.Err() != nil || tx == nil || now.IsZero() || authority.protocol != 8 ||
		len(hostKey) != ed25519.PublicKeySize || !scope.valid() ||
		verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil ||
		authority.scope.RelayID != scope.RelayID || authority.scope.GenerationID != scope.GenerationID {
		return denied, errRelaySessionDenied
	}
	digest, err := opaqueFriendBearerDigest(input.Capability)
	if err != nil {
		return denied, errRelaySessionDenied
	}
	leaseJSON, genesisJSON, err := relaypolicy.ReadFriendDecisionV7LeaseMarker(ctx, tx,
		authority.scope, digest)
	if err != nil {
		return denied, errRelaySessionDenied
	}
	var lease relayFriendDecisionV7HolderLease
	if json.Unmarshal([]byte(leaseJSON), &lease) != nil ||
		!lease.verifySignature(hostKey, lease.IssuedAtMS) ||
		lease.Scope != scope || lease.CapabilityDigest != hex.EncodeToString(digest[:]) ||
		lease.Decision.RequestID != input.RequestID ||
		lease.Decision.RecipientID != input.RecipientID ||
		lease.Holder.DeviceID != input.RecipientDeviceID ||
		lease.Decision.RequesterID != session.Claim.ProfileID {
		return denied, errRelaySessionDenied
	}
	currentHead, err := authority.current(ctx, tx)
	if err != nil || currentHead.Revision <= lease.Head.Revision {
		return denied, errRelaySessionDenied
	}
	current, originalRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
		authority.scope, lease.Decision.RequesterID, lease.Decision.RequestID)
	if err != nil || current.RequestDigest != lease.Decision.FriendRequestDigest ||
		current.RecipientID != lease.Decision.RecipientID ||
		current.CurrentDeviceID != lease.Decision.CurrentDeviceID ||
		current.Epoch != lease.Decision.Epoch || current.HeadDigest != lease.Decision.HeadDigest ||
		current.Phase != "ACTIVE" || current.PendingDigest != "" ||
		current.AckDigest != "" || current.ClosedAtMS != 0 {
		return denied, errRelaySessionDenied
	}
	var original relayFriendRequestCommitment
	if json.Unmarshal([]byte(originalRaw), &original) != nil {
		return denied, errRelaySessionDenied
	}
	holders, err := readVerifiedFriendDecisionV7Holders(ctx, tx, authority.scope,
		current, original, json.RawMessage(genesisJSON))
	if err != nil {
		return denied, errRelaySessionDenied
	}
	bounded, err := friendDecisionV7HolderLimits(approved, lease, len(holders))
	if err != nil {
		return denied, errRelaySessionDenied
	}
	basis, until, err := readCurrentFriendDecisionV7LeaseBasis(ctx, tx,
		authority.scope, current, json.RawMessage(originalRaw), json.RawMessage(genesisJSON),
		lease.Holder.DeviceID, lease.ClientNonce, now)
	if err != nil || basis != lease.Holder || until <= now.UnixMilli() {
		return denied, errRelaySessionDenied
	}
	requesterDevice, requesterGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
		authority.scope, current.RequesterID, current.RequestID, current.RecipientID)
	if err != nil || requesterDevice != session.Claim.DeviceID || requesterGrant != session.GrantID {
		return denied, errRelaySessionDenied
	}
	requesterRoster, err := loadRelayRoster(ctx, tx, authority.scope, current.RequesterID)
	if err != nil || requesterRoster.quarantined || requesterRoster.head != session.Claim.RosterHead ||
		requesterRoster.proof.Record.ExpiresMS <= now.UnixMilli() {
		return denied, errRelaySessionDenied
	}
	return bounded, nil
}
