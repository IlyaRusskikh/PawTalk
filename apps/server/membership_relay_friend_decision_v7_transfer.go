package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

// V7 has a separate signed proof domain. A current head and the exact signed
// genesis must converge through every immutable, Host-projected lineage row;
// a v6 transfer payload is never retried under this entry point.
func (mailbox relayDeviceMailbox) beginFriendDecisionTransferV7(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID string,
	genesisRaw, transferRaw json.RawMessage) error {
	if mailbox.gate == nil || mailbox.gate.authority.protocol != 7 ||
		!mailbox.friendDecisionMutationAllowed() || mailbox.friendRequests == nil ||
		mailbox.signalPreKeys == nil ||
		binding == [32]byte{} || !validHexID(requesterID, 64) || !validHexID(requestID, 64) ||
		len(genesisRaw) < 2 || len(genesisRaw) > 2048 ||
		len(transferRaw) < 2 || len(transferRaw) > 2048 {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		current, raw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || current.RecipientID != session.Claim.ProfileID ||
			current.CurrentDeviceID != session.Claim.DeviceID || current.ClosedAtMS != 0 ||
			(current.Phase != "ACTIVE" && current.Phase != "TRANSFERRING") {
			return errRelaySessionDenied
		}
		var candidate relayFriendRequestCommitment
		if json.Unmarshal([]byte(raw), &candidate) != nil {
			return errRelaySessionDenied
		}
		original, _, err := verifyRelayFriendRequestCommitment(json.RawMessage(raw),
			gate.authority.scope, requesterID, current.RecipientID, candidate.RecipientDeviceID,
			requestID, candidate.ExpiresAtMS)
		if err != nil || original.RequestDigest != current.RequestDigest {
			return errRelaySessionDenied
		}
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, current.RecipientID)
		if err != nil || roster.quarantined || roster.head != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		now := gate.clock().UnixMilli()
		grantUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now,
			session.Claim.ProfileID, session.GrantID)
		if err != nil {
			return errRelaySessionDenied
		}
		active := current
		active.Phase, active.PendingDigest, active.AckDigest = "ACTIVE", "", ""
		if predecessor, err := verifyCurrentFriendDecisionV7Chain(ctx, tx,
			gate.authority.scope, active, original, genesisRaw); err != nil || predecessor != 7 {
			return errRelaySessionDenied
		}
		transfer, digest, err := verifyFriendDecisionV7Transfer(transferRaw, active, roster, 7,
			now, min(original.ExpiresAtMS, roster.proof.Record.ExpiresMS, grantUntil))
		if err != nil || transfer.ToEpoch != current.Epoch+1 {
			return errRelaySessionDenied
		}
		if current.Phase == "TRANSFERRING" {
			if current.PendingDigest == digest {
				return errRelayFriendDecisionTransferAlreadyCommitted
			}
			return errRelaySessionDenied
		}
		if !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		encoded, err := json.Marshal(roster.proof)
		if err != nil || relaypolicy.StoreFriendDecisionRosterProof(ctx, tx, gate.authority.scope,
			current.RecipientID, roster.head, string(encoded)) != nil {
			return errRelaySessionDenied
		}
		return relaypolicy.BeginFriendDecisionTransfer(ctx, tx, gate.authority.scope, current, digest)
	})
	if errors.Is(err, errRelayFriendDecisionTransferAlreadyCommitted) && !gate.runtime.authorityUncertain {
		return nil
	}
	return err
}
