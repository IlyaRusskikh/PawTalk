package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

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

// The original request device, under its original grant, acknowledges the
// exact v7 handoff. The signed genesis and Host-projected lineage are checked
// again so a pending digest cannot be used as a substitute for audience proof.
func (mailbox relayDeviceMailbox) acknowledgeFriendDecisionTransferV7(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID string,
	genesisRaw, transferRaw, ackRaw json.RawMessage) error {
	if mailbox.gate == nil || mailbox.gate.authority.protocol != 7 ||
		!mailbox.friendDecisionMutationAllowed() || mailbox.friendRequests == nil ||
		mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) {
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
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID != requesterID {
			return errRelaySessionDenied
		}
		current, raw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || current.Phase != "TRANSFERRING" || current.ClosedAtMS != 0 ||
			current.PendingDigest == "" {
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
		originalDevice, originalGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			gate.authority.scope, requesterID, requestID, current.RecipientID)
		if err != nil || originalDevice != session.Claim.DeviceID || originalGrant != session.GrantID {
			return errRelaySessionDenied
		}
		requesterRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, requesterID)
		if err != nil || requesterRoster.quarantined || requesterRoster.head != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		recipientRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, current.RecipientID)
		if err != nil || recipientRoster.quarantined {
			return errRelaySessionDenied
		}
		now := gate.clock().UnixMilli()
		grantUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now, requesterID, session.GrantID)
		if err != nil {
			return errRelaySessionDenied
		}
		_, recipientUntil, err := relaypolicy.UniqueActiveGrant(ctx, tx, now, current.RecipientID)
		if err != nil {
			return errRelaySessionDenied
		}
		active := current
		active.Phase, active.PendingDigest, active.AckDigest = "ACTIVE", "", ""
		if predecessor, err := verifyCurrentFriendDecisionV7Chain(ctx, tx,
			gate.authority.scope, active, original, genesisRaw); err != nil || predecessor != 7 {
			return errRelaySessionDenied
		}
		transfer, digest, err := verifyFriendDecisionV7Transfer(transferRaw, active,
			recipientRoster, 7, now, min(original.ExpiresAtMS,
				recipientRoster.proof.Record.ExpiresMS, requesterRoster.proof.Record.ExpiresMS,
				grantUntil, recipientUntil))
		if err != nil || digest != current.PendingDigest {
			return errRelaySessionDenied
		}
		ackDigest, err := verifyFriendDecisionV7RequesterAck(ackRaw, transfer, digest,
			original.RequesterRoot, now)
		if err != nil {
			return errRelaySessionDenied
		}
		if current.AckDigest == ackDigest {
			return errRelayFriendDecisionAckAlreadyCommitted
		}
		if current.AckDigest != "" || !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		return relaypolicy.RecordFriendDecisionAck(ctx, tx, gate.authority.scope, current, ackDigest)
	})
	if errors.Is(err, errRelayFriendDecisionAckAlreadyCommitted) && !gate.runtime.authorityUncertain {
		return nil
	}
	return err
}

// The signed successor confirmation and complete exact predecessor proof are
// inserted into the immutable Host-projected lineage before the epoch CAS.
// A reply cannot be lost and then replaced by another signed confirmation.
func (mailbox relayDeviceMailbox) confirmFriendDecisionTransferV7(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID string,
	genesisRaw, transferRaw, ackRaw, confirmationRaw json.RawMessage) error {
	if mailbox.gate == nil || mailbox.gate.authority.protocol != 7 ||
		!mailbox.friendDecisionMutationAllowed() || mailbox.friendRequests == nil ||
		mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) {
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
			current.ClosedAtMS != 0 || (current.Phase != "TRANSFERRING" && current.Phase != "ACTIVE") {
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
		originalDevice, originalGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			gate.authority.scope, requesterID, requestID, current.RecipientID)
		if err != nil {
			return errRelaySessionDenied
		}
		requesterRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, requesterID)
		if err != nil || requesterRoster.quarantined ||
			slices.IndexFunc(requesterRoster.proof.Record.Devices,
				func(device relayRosterDevice) bool { return device.DeviceID == originalDevice }) < 0 {
			return errRelaySessionDenied
		}
		recipientRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, current.RecipientID)
		if err != nil || recipientRoster.quarantined || recipientRoster.head != session.Claim.RosterHead {
			return errRelaySessionDenied
		}
		now := gate.clock().UnixMilli()
		requesterUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now, requesterID, originalGrant)
		if err != nil {
			return errRelaySessionDenied
		}
		recipientUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now,
			session.Claim.ProfileID, session.GrantID)
		if err != nil {
			return errRelaySessionDenied
		}
		var transfer relayFriendDecisionV7Transfer
		if json.Unmarshal(transferRaw, &transfer) != nil || transfer.OriginProtocol != 7 {
			return errRelaySessionDenied
		}
		transferSum, ackSum := sha256.Sum256(transferRaw), sha256.Sum256(ackRaw)
		transferDigest, ackDigest := hex.EncodeToString(transferSum[:]), hex.EncodeToString(ackSum[:])
		confirmationDigest, err := verifyFriendDecisionV7Confirmation(confirmationRaw,
			transfer, transferDigest, ackDigest, now)
		if err != nil {
			return errRelaySessionDenied
		}
		if current.Phase == "ACTIVE" {
			if current.Epoch != transfer.ToEpoch || current.CurrentDeviceID != session.Claim.DeviceID ||
				current.CurrentDeviceID != transfer.ToDeviceID || current.HeadDigest != confirmationDigest ||
				now >= min(original.ExpiresAtMS, requesterUntil, recipientUntil,
					requesterRoster.proof.Record.ExpiresMS, recipientRoster.proof.Record.ExpiresMS) {
				return errRelaySessionDenied
			}
			if origin, err := verifyCurrentFriendDecisionV7Chain(ctx, tx, gate.authority.scope,
				current, original, genesisRaw); err != nil || origin != 7 {
				return errRelaySessionDenied
			}
			stored, err := relaypolicy.ReadFriendDecisionLineage(ctx, tx, gate.authority.scope,
				requesterID, requestID, transfer.FromEpoch)
			if err != nil || stored.IntentJSON != string(transferRaw) ||
				stored.RequesterAckJSON != string(ackRaw) || stored.ConfirmationJSON != string(confirmationRaw) {
				return errRelaySessionDenied
			}
			return errRelayFriendDecisionConfirmationAlreadyCommitted
		}
		if transfer.ToDeviceID != session.Claim.DeviceID || current.PendingDigest != transferDigest ||
			current.AckDigest != ackDigest {
			return errRelaySessionDenied
		}
		active := current
		active.Phase, active.PendingDigest, active.AckDigest = "ACTIVE", "", ""
		if origin, err := verifyCurrentFriendDecisionV7Chain(ctx, tx, gate.authority.scope,
			active, original, genesisRaw); err != nil || origin != 7 {
			return errRelaySessionDenied
		}
		transfer, digest, err := verifyFriendDecisionV7Transfer(transferRaw, active,
			recipientRoster, 7, now, min(original.ExpiresAtMS, requesterUntil,
				recipientUntil, requesterRoster.proof.Record.ExpiresMS,
				recipientRoster.proof.Record.ExpiresMS))
		if err != nil || digest != transferDigest {
			return errRelaySessionDenied
		}
		if _, err := verifyFriendDecisionV7RequesterAck(ackRaw, transfer,
			transferDigest, original.RequesterRoot, now); err != nil {
			return errRelaySessionDenied
		}
		if !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		edge := relaypolicy.FriendDecisionLineage{RequesterID: requesterID,
			RequestID: requestID, RequestDigest: current.RequestDigest,
			RecipientID: current.RecipientID, FromEpoch: current.Epoch,
			ToEpoch: transfer.ToEpoch, PredecessorHead: current.HeadDigest,
			SuccessorHead: confirmationDigest, OriginProtocol: 7, PredecessorProtocol: 7,
			TransferDigest: transferDigest, RequesterAckDigest: ackDigest,
			ConfirmationDigest: confirmationDigest, RosterHead: transfer.RosterHead,
			IntentJSON: string(transferRaw), RequesterAckJSON: string(ackRaw),
			ConfirmationJSON: string(confirmationRaw)}
		edge.ProofDigest = edge.CanonicalProofDigest(gate.authority.scope)
		if err := relaypolicy.InsertFriendDecisionLineage(ctx, tx, gate.authority.scope, edge); err != nil {
			return errRelaySessionDenied
		}
		return relaypolicy.ConfirmFriendDecisionTransfer(ctx, tx, gate.authority.scope,
			current, transfer.ToDeviceID, confirmationDigest)
	})
	if errors.Is(err, errRelayFriendDecisionConfirmationAlreadyCommitted) && !gate.runtime.authorityUncertain {
		return nil
	}
	return err
}
