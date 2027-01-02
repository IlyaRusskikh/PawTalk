package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// V7's exact successor control route uses the Host-projected signed lineage.
// It cannot authorize ordinary DM or expose the E2EE control plaintext. This
// handoff path does not qualify capacity or routes for all historical holders.
func (mailbox relayDeviceMailbox) issueFriendDecisionSuccessorControlV7(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID, bearer string,
	genesisRaw, transferRaw, ackRaw json.RawMessage, requestedExpiry time.Time) (time.Time, error) {
	if mailbox.gate == nil || mailbox.gate.authority.protocol != 7 ||
		!mailbox.friendDecisionMutationAllowed() ||
		!mailbox.qualifiedOpaqueFriendControlCapacity() || mailbox.opaqueFriendLimits.MaxCapabilitiesPerRequest < 3 ||
		mailbox.friendRequests == nil || mailbox.signalPreKeys == nil || binding == [32]byte{} ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) ||
		!requestedExpiry.Equal(time.UnixMilli(requestedExpiry.UnixMilli())) ||
		len(genesisRaw) < 2 || len(genesisRaw) > 2048 ||
		len(transferRaw) < 2 || len(transferRaw) > 2048 || len(ackRaw) < 2 || len(ackRaw) > 2048 {
		return time.Time{}, relaypolicy.ErrOpaqueFriendDenied
	}
	secretDigest, err := opaqueFriendBearerDigest(bearer)
	if err != nil {
		return time.Time{}, err
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return time.Time{}, err
	}
	var expiry time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID != requesterID {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		scope := gate.authority.scope
		current, raw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, scope, requesterID, requestID)
		if err != nil || current.Phase != "TRANSFERRING" || current.AckDigest == "" || current.ClosedAtMS != 0 {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		var commitment relayFriendRequestCommitment
		if json.Unmarshal([]byte(raw), &commitment) != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		original, _, err := verifyRelayFriendRequestCommitment(json.RawMessage(raw), scope,
			requesterID, current.RecipientID, commitment.RecipientDeviceID,
			requestID, commitment.ExpiresAtMS)
		if err != nil || original.RequestDigest != current.RequestDigest {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		originalDevice, originalGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			scope, requesterID, requestID, current.RecipientID)
		if err != nil || originalDevice != session.Claim.DeviceID || originalGrant != session.GrantID {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		now := gate.clock()
		requesterRoster, err := loadRelayRoster(ctx, tx, scope, requesterID)
		if err != nil || requesterRoster.quarantined || requesterRoster.head != session.Claim.RosterHead ||
			requesterRoster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		recipientRoster, err := loadRelayRoster(ctx, tx, scope, current.RecipientID)
		if err != nil || recipientRoster.quarantined || recipientRoster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		requesterUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), requesterID, originalGrant)
		if err != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		successorGrant, successorUntil, err := relaypolicy.UniqueActiveGrant(ctx, tx, now.UnixMilli(), current.RecipientID)
		if err != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		until := min(commitment.ExpiresAtMS, requesterUntil, successorUntil,
			requesterRoster.proof.Record.ExpiresMS, recipientRoster.proof.Record.ExpiresMS)
		active := current
		active.Phase, active.PendingDigest, active.AckDigest = "ACTIVE", "", ""
		if origin, err := verifyCurrentFriendDecisionV7Chain(ctx, tx, scope,
			active, original, genesisRaw); err != nil || origin != 7 {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		transfer, transferDigest, err := verifyFriendDecisionV7Transfer(transferRaw, active,
			recipientRoster, 7, now.UnixMilli(), until)
		if err != nil || transferDigest != current.PendingDigest || transfer.ToEpoch != current.Epoch+1 ||
			!slices.ContainsFunc(recipientRoster.proof.Record.Devices,
				func(device relayRosterDevice) bool { return device.DeviceID == transfer.ToDeviceID }) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		ackDigest, err := verifyFriendDecisionV7RequesterAck(ackRaw, transfer, transferDigest,
			commitment.RequesterRoot, now.UnixMilli())
		if err != nil || ackDigest != current.AckDigest {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		var reserved int
		if tx.QueryRowContext(ctx, `SELECT 1 FROM main.relay_friend_decision_successor_prekeys
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND epoch=?
			AND request_digest=? AND decision_head_digest=? AND successor_device_id=?
			AND requester_device_id=? AND requester_grant_id=? AND successor_grant_id=?
			AND requester_roster_head=? AND successor_roster_head=? AND operation_id=?
			AND expires_at_ms>=? AND revoked_at_ms=0`, scope.RelayID, scope.GenerationID,
			requesterID, requestID, transfer.ToEpoch, current.RequestDigest, current.HeadDigest,
			transfer.ToDeviceID, originalDevice, originalGrant, successorGrant,
			requesterRoster.head, recipientRoster.head, ackDigest, now.UnixMilli()).Scan(&reserved) != nil {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		expiry = requestedExpiry
		if !expiry.After(now) || expiry.UnixMilli() > until ||
			expiry.After(now.Add(mailbox.opaqueFriendLimits.MaxLifetime)) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		// One active bearer per exact request/device pair. A caller cannot
		// consume every future handoff slot by repeatedly issuing new secrets
		// for the same signed transfer. Revocation is a generation tombstone.
		rows, err := tx.QueryContext(ctx, `SELECT secret_digest,expires_at_ms,revoked_at_ms
			FROM main.relay_friend_opaque_capabilities
			WHERE relay_id=? AND generation_id=? AND request_id=?
			AND sender_id=? AND sender_device_id=? AND recipient_id=? AND recipient_device_id=?`,
			scope.RelayID, scope.GenerationID, requestID, requesterID, originalDevice,
			current.RecipientID, transfer.ToDeviceID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var existingDigest []byte
			var existingExpiry, revokedMS int64
			if err := rows.Scan(&existingDigest, &existingExpiry, &revokedMS); err != nil {
				rows.Close()
				return err
			}
			if revokedMS != 0 {
				rows.Close()
				return relaypolicy.ErrOpaqueFriendDenied
			}
			if existingExpiry > now.UnixMilli() {
				exactRetry := bytes.Equal(existingDigest, secretDigest[:]) && existingExpiry == expiry.UnixMilli()
				rows.Close()
				if exactRetry {
					return errRelaySuccessorControlUnchanged
				}
				return relaypolicy.ErrOpaqueFriendDenied
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return relaypolicy.ErrOpaqueFriendDenied
		}
		return relaypolicy.RecordOpaqueFriendPrototypeCapability(ctx, tx, scope, now,
			*mailbox.opaqueFriendLimits, relaypolicy.OpaqueFriendCapability{
				RequestID: requestID, SenderID: requesterID, SenderDeviceID: originalDevice,
				SenderGrantID: originalGrant, RecipientID: current.RecipientID,
				RecipientDeviceID: transfer.ToDeviceID, RecipientGrantID: successorGrant,
				SecretDigest: secretDigest, ExpiresAt: expiry,
			})
	})
	if err != nil && (!errors.Is(err, errRelaySuccessorControlUnchanged) || gate.runtime.authorityUncertain) {
		return time.Time{}, err
	}
	if !expiry.After(gate.clock()) {
		return time.Time{}, relaypolicy.ErrOpaqueFriendDenied
	}
	return expiry, nil
}
