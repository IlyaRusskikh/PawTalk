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

// The caller must additionally hold a live Host operation fence and verify
// its TLS-bound requester submit session. This exact writer path rechecks the
// signed Host lease, complete historical audience and current identities in
// the same transaction that records the opaque capability. No event kind is
// visible to the Relay ledger.
func recordFriendDecisionV7HolderCapability(ctx context.Context, tx *sql.Tx,
	authority relayAuthorityDatabase, scope relayCommunityAuthorityScope,
	lease relayFriendDecisionV7HolderLease, hostKey ed25519.PublicKey,
	genesisRaw json.RawMessage, senderDeviceID, senderGrantID, bearer string,
	requestedExpiry, now time.Time, approved relaypolicy.OpaqueFriendLimits) error {
	return recordFriendDecisionV7HolderCapabilityInBatch(ctx, tx, authority, scope,
		lease, hostKey, genesisRaw, senderDeviceID, senderGrantID, bearer,
		requestedExpiry, now, approved, false)
}

// skipHeadCheck is allowed only for later members of a prevalidated complete
// batch in one SQLite writer transaction. The first member checks the exact
// Host head; earlier inserts change the projection before FINALIZE.
func recordFriendDecisionV7HolderCapabilityInBatch(ctx context.Context, tx *sql.Tx,
	authority relayAuthorityDatabase, scope relayCommunityAuthorityScope,
	lease relayFriendDecisionV7HolderLease, hostKey ed25519.PublicKey,
	genesisRaw json.RawMessage, senderDeviceID, senderGrantID, bearer string,
	requestedExpiry, now time.Time, approved relaypolicy.OpaqueFriendLimits,
	skipHeadCheck bool) error {
	if ctx == nil || tx == nil || ctx.Err() != nil || authority.protocol != 8 || now.IsZero() ||
		!lease.verifySignature(hostKey, now.UnixMilli()) || lease.Scope != scope ||
		authority.scope.RelayID != scope.RelayID || authority.scope.GenerationID != scope.GenerationID ||
		!requestedExpiry.Equal(time.UnixMilli(requestedExpiry.UnixMilli())) ||
		!validHexID(senderDeviceID, 64) || !validHexID(senderGrantID, 64) ||
		verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil {
		return errRelaySessionDenied
	}
	if !skipHeadCheck {
		currentHead, err := authority.current(ctx, tx)
		if err != nil || currentHead != lease.Head {
			return errRelaySessionDenied
		}
	}
	digest, err := opaqueFriendBearerDigest(bearer)
	if err != nil || hex.EncodeToString(digest[:]) != lease.CapabilityDigest {
		return errRelaySessionDenied
	}
	current, originalRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, authority.scope,
		lease.Decision.RequesterID, lease.Decision.RequestID)
	if err != nil || current.RequestDigest != lease.Decision.FriendRequestDigest ||
		current.RecipientID != lease.Decision.RecipientID || current.CurrentDeviceID != lease.Decision.CurrentDeviceID ||
		current.Epoch != lease.Decision.Epoch || current.HeadDigest != lease.Decision.HeadDigest ||
		current.Phase != "ACTIVE" || current.PendingDigest != lease.Decision.PendingDigest ||
		current.AckDigest != lease.Decision.AckDigest || current.ClosedAtMS != lease.Decision.ClosedAtMS {
		return errRelaySessionDenied
	}
	var original relayFriendRequestCommitment
	if json.Unmarshal([]byte(originalRaw), &original) != nil {
		return errRelaySessionDenied
	}
	holders, err := readVerifiedFriendDecisionV7Holders(ctx, tx, authority.scope, current, original, genesisRaw)
	if err != nil {
		return errRelaySessionDenied
	}
	bounded, err := friendDecisionV7HolderLimits(approved, lease, len(holders))
	if err != nil {
		return errRelaySessionDenied
	}
	basis, until, err := readCurrentFriendDecisionV7LeaseBasis(ctx, tx, authority.scope, current,
		json.RawMessage(originalRaw), genesisRaw, lease.Holder.DeviceID, lease.ClientNonce, now)
	if err != nil || basis != lease.Holder {
		return errRelaySessionDenied
	}
	requesterDevice, requesterGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
		authority.scope, current.RequesterID, current.RequestID, current.RecipientID)
	if err != nil || requesterDevice != senderDeviceID || requesterGrant != senderGrantID {
		return errRelaySessionDenied
	}
	_, holderGrant, _, err := currentFriendDecisionV7HolderIdentity(ctx, tx, authority.scope,
		friendEventFenceHolder{DeviceID: basis.DeviceID, DeviceKey: basis.DeviceKey}, current.RecipientID, now)
	if err != nil {
		return errRelaySessionDenied
	}
	if !requestedExpiry.After(now) || requestedExpiry.UnixMilli() > until ||
		requestedExpiry.After(now.Add(time.Duration(lease.Budget.MaxCapabilityLifetimeMS)*time.Millisecond)) {
		return errRelaySessionDenied
	}
	if err := relaypolicy.RecordOpaqueFriendPrototypeCapability(ctx, tx, authority.scope, now, bounded,
		relaypolicy.OpaqueFriendCapability{RequestID: current.RequestID,
			SenderID: current.RequesterID, SenderDeviceID: requesterDevice, SenderGrantID: requesterGrant,
			RecipientID: current.RecipientID, RecipientDeviceID: basis.DeviceID,
			RecipientGrantID: holderGrant, SecretDigest: digest, ExpiresAt: requestedExpiry}); err != nil {
		return err
	}
	leaseJSON, err := json.Marshal(lease)
	if err != nil || len(leaseJSON) > 4096 || len(genesisRaw) > 2048 {
		return errRelaySessionDenied
	}
	return relaypolicy.RecordFriendDecisionV7LeaseMarker(ctx, tx, authority.scope,
		digest, string(leaseJSON), string(genesisRaw))
}
