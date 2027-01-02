package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// V7 uses a separate typed proof domain and the complete pinned lineage.
// This only reserves a one-time publication for an acknowledged successor.
func (mailbox relayDeviceMailbox) claimFriendDecisionSuccessorPreKeyV7(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID string,
	genesisRaw, transferRaw, ackRaw json.RawMessage,
	send func(context.Context, relaySignalPreKeyProof) error) error {
	if mailbox.gate == nil || mailbox.gate.authority.protocol != 7 ||
		!mailbox.friendDecisionMutationAllowed() ||
		mailbox.friendRequests == nil || mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) || send == nil ||
		len(genesisRaw) < 2 || len(genesisRaw) > 2048 ||
		len(transferRaw) < 2 || len(transferRaw) > 2048 || len(ackRaw) < 2 || len(ackRaw) > 2048 {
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
	var proof relaySignalPreKeyProof
	var handoffUntil time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID != requesterID {
			return errRelaySessionDenied
		}
		scope := gate.authority.scope
		current, raw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, scope, requesterID, requestID)
		if err != nil || current.Phase != "TRANSFERRING" || current.AckDigest == "" ||
			current.ClosedAtMS != 0 {
			return errRelaySessionDenied
		}
		var commitment relayFriendRequestCommitment
		if json.Unmarshal([]byte(raw), &commitment) != nil {
			return errRelaySessionDenied
		}
		original, _, err := verifyRelayFriendRequestCommitment(json.RawMessage(raw), scope,
			requesterID, current.RecipientID, commitment.RecipientDeviceID,
			requestID, commitment.ExpiresAtMS)
		if err != nil || original.RequestDigest != current.RequestDigest {
			return errRelaySessionDenied
		}
		originalDevice, originalGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			scope, requesterID, requestID, current.RecipientID)
		if err != nil || originalDevice != session.Claim.DeviceID || originalGrant != session.GrantID {
			return errRelaySessionDenied
		}
		now := gate.clock()
		requesterRoster, err := loadRelayRoster(ctx, tx, scope, requesterID)
		if err != nil || requesterRoster.quarantined || requesterRoster.head != session.Claim.RosterHead ||
			requesterRoster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return errRelaySessionDenied
		}
		recipientRoster, err := loadRelayRoster(ctx, tx, scope, current.RecipientID)
		if err != nil || recipientRoster.quarantined || recipientRoster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return errRelaySessionDenied
		}
		requesterUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), requesterID, originalGrant)
		if err != nil {
			return errRelaySessionDenied
		}
		successorGrant, successorUntil, err := relaypolicy.UniqueActiveGrant(ctx, tx, now.UnixMilli(), current.RecipientID)
		if err != nil {
			return errRelaySessionDenied
		}
		until := min(commitment.ExpiresAtMS, requesterUntil, successorUntil,
			requesterRoster.proof.Record.ExpiresMS, recipientRoster.proof.Record.ExpiresMS)
		active := current
		active.Phase, active.PendingDigest, active.AckDigest = "ACTIVE", "", ""
		if origin, err := verifyCurrentFriendDecisionV7Chain(ctx, tx, scope,
			active, original, genesisRaw); err != nil || origin != 7 {
			return errRelaySessionDenied
		}
		transfer, digest, err := verifyFriendDecisionV7Transfer(transferRaw, active,
			recipientRoster, 7, now.UnixMilli(), until)
		if err != nil || digest != current.PendingDigest || transfer.ToEpoch != current.Epoch+1 ||
			!slices.ContainsFunc(recipientRoster.proof.Record.Devices,
				func(device relayRosterDevice) bool { return device.DeviceID == transfer.ToDeviceID }) {
			return errRelaySessionDenied
		}
		ackDigest, err := verifyFriendDecisionV7RequesterAck(ackRaw, transfer, digest,
			commitment.RequesterRoot, now.UnixMilli())
		if err != nil || ackDigest != current.AckDigest {
			return errRelaySessionDenied
		}
		claim, err := relaypolicy.ClaimFriendDecisionSuccessorPreKey(ctx, tx, scope, now,
			relaypolicy.SuccessorPreKeyClaim{RequesterID: requesterID, RequestID: requestID,
				RequestDigest: current.RequestDigest, Epoch: transfer.ToEpoch,
				DecisionHeadDigest: current.HeadDigest, SuccessorID: current.RecipientID,
				SuccessorDeviceID: transfer.ToDeviceID, RequesterDeviceID: originalDevice,
				RequesterGrantID: originalGrant, SuccessorGrantID: successorGrant,
				RequesterRosterHead: requesterRoster.head, SuccessorRosterHead: recipientRoster.head,
				OperationID: ackDigest, ExpiresAtMS: transfer.ExpiresAtMS},
			gate.checkNewGrantWork(ctx, tx, now))
		if err != nil {
			return err
		}
		proof, err = readClaimedRelaySignalPreKey(scope, recipientRoster, claim.Publication, now)
		if err != nil {
			return err
		}
		handoffUntil = time.UnixMilli(min(session.ExpiresMS, claim.ExpiresAtMS, transfer.ExpiresAtMS))
		if !handoffUntil.After(gate.clock()) || !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		if !claim.Inserted {
			return errRelaySuccessorClaimUnchanged
		}
		return nil
	})
	if err != nil && (!errors.Is(err, errRelaySuccessorClaimUnchanged) || gate.runtime.authorityUncertain) {
		return err
	}
	// The exact persisted publication is returned only after Host FINALIZE.
	handoff, cancel := context.WithDeadline(held, handoffUntil)
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, proof); err != nil {
		return err
	}
	return handoff.Err()
}
