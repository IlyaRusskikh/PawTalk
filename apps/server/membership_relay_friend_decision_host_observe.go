package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// An addressed recipient may inspect a fresh decision head for its original
// request. This is observation only: the Host proof never authorizes an
// acceptance without the signed Client chain and all-holder checks.
func (mailbox relayDeviceMailbox) friendDecisionHostObservationEnabled() bool {
	if mailbox.gate == nil || mailbox.friendRequests == nil || mailbox.friendDecisionHostObserve == nil ||
		len(mailbox.friendDecisionHostKey) != 32 {
		return false
	}
	protocol := mailbox.gate.authority.protocol
	scope := mailbox.friendDecisionHostScope
	return (protocol == 5 || protocol == 6 || protocol == 7 ||
		protocol == 8 && mailbox.friendDecisionV7Qualified) && scope.valid() &&
		scope.Project == mailbox.gate.project &&
		scope.RelayID == mailbox.gate.authority.scope.RelayID &&
		scope.GenerationID == mailbox.gate.authority.scope.GenerationID
}

func (mailbox relayDeviceMailbox) observeFriendDecisionHost(ctx context.Context, binding [32]byte,
	credential, requesterID, requestID, requestDigest, clientNonce string,
	send func(context.Context, relayFriendDecisionHostAttestation) error) error {
	if !mailbox.friendDecisionHostObservationEnabled() || binding == [32]byte{} || send == nil || !validHexID(requesterID, 64) ||
		!validHexID(requestID, 64) || !validHexID(requestDigest, 64) || !validHexID(clientNonce, 64) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := mailbox.friendDecisionHostScope
	if !scope.valid() || scope.Project != gate.project ||
		scope.RelayID != gate.authority.scope.RelayID ||
		scope.GenerationID != gate.authority.scope.GenerationID {
		return errRelaySessionDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var deadline time.Time
	check := func(ctx context.Context, tx *sql.Tx) error {
		if verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil {
			return errRelaySessionDenied
		}
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil && gate.authority.protocol >= 6 {
			session, err = gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		}
		if err != nil || (session.Claim.ProfileID == requesterID && gate.authority.protocol < 6) {
			return errRelaySessionDenied
		}
		now := gate.clock()
		current, raw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, gate.authority.scope,
			requesterID, requestID)
		if err != nil || current.RequestDigest != requestDigest ||
			(session.Claim.ProfileID != requesterID && current.RecipientID != session.Claim.ProfileID) {
			return errRelaySessionDenied
		}
		var commitment relayFriendRequestCommitment
		if json.Unmarshal([]byte(raw), &commitment) != nil {
			return errRelaySessionDenied
		}
		if _, _, err := verifyRelayFriendRequestCommitment(json.RawMessage(raw), gate.authority.scope,
			requesterID, current.RecipientID, commitment.RecipientDeviceID,
			requestID, commitment.ExpiresAtMS); err != nil || commitment.RequestDigest != requestDigest {
			return errRelaySessionDenied
		}
		originalDevice, originalGrant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			gate.authority.scope, requesterID, requestID, current.RecipientID)
		if err != nil {
			return errRelaySessionDenied
		}
		requesterRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, requesterID)
		if err != nil || requesterRoster.quarantined || requesterRoster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return errRelaySessionDenied
		}
		requesterDeviceCurrent := false
		for _, device := range requesterRoster.proof.Record.Devices {
			if device.DeviceID == originalDevice {
				requesterDeviceCurrent = true
				break
			}
		}
		if !requesterDeviceCurrent {
			return errRelaySessionDenied
		}
		requesterUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), requesterID, originalGrant)
		if err != nil {
			return errRelaySessionDenied
		}
		publicationUntil := commitment.ExpiresAtMS
		var recipientUntil int64
		if session.Claim.ProfileID == requesterID {
			if _, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit); err != nil ||
				session.Claim.DeviceID != originalDevice || session.GrantID != originalGrant ||
				session.Claim.RosterHead != requesterRoster.head {
				return errRelaySessionDenied
			}
			recipientUntil = commitment.ExpiresAtMS
		} else {
			if _, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive); err != nil {
				return errRelaySessionDenied
			}
			recipientRoster, err := loadRelayRoster(ctx, tx, gate.authority.scope, current.RecipientID)
			if err != nil || recipientRoster.quarantined || recipientRoster.head != session.Claim.RosterHead ||
				recipientRoster.proof.Record.ExpiresMS <= now.UnixMilli() {
				return errRelaySessionDenied
			}
			if session.Claim.DeviceID != commitment.RecipientDeviceID {
				if gate.authority.protocol < 6 || !relayFriendDecisionSuccessorObserver(ctx, tx,
					gate.authority.scope, current, session.Claim.DeviceID, session.GrantID,
					requesterRoster.head, recipientRoster.head, now.UnixMilli()) {
					return errRelaySessionDenied
				}
			} else {
				address, until, err := relaypolicy.ReadPublishedFriendRequestAddress(ctx, tx, gate.authority.scope, now,
					relaypolicy.FriendRequestDeliveryTarget{RequesterID: requesterID, RequestID: requestID,
						RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}, session.GrantID)
				if err != nil {
					return errRelaySessionDenied
				}
				publicationUntil = until.UnixMilli()
				var signal relaySignalIdentityProof
				if json.Unmarshal([]byte(address.SenderSignalProof), &signal) != nil ||
					signal.ProfileID != requesterID || signal.DeviceID != originalDevice {
					return errRelaySessionDenied
				}
				if _, err := resolveFriendRequestSenderProof(signal, address, requesterRoster, now); err != nil {
					return errRelaySessionDenied
				}
			}
			recipientUntil, err = relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(),
				session.Claim.ProfileID, session.GrantID)
			if err != nil {
				return errRelaySessionDenied
			}
			recipientUntil = min(recipientUntil, recipientRoster.proof.Record.ExpiresMS)
		}
		deadline = time.UnixMilli(min(session.ExpiresMS, requesterUntil, recipientUntil,
			requesterRoster.proof.Record.ExpiresMS, commitment.ExpiresAtMS, publicationUntil))
		if !deadline.After(now) {
			return errRelaySessionDenied
		}
		return nil
	}
	if err := gate.authorityTransaction(held, check); err != nil {
		return err
	}
	artifact, err := mailbox.friendDecisionHostObserve(held, observation.head,
		requesterID, requestID, requestDigest, clientNonce)
	if err != nil {
		return errRelaySessionDenied
	}
	if artifact.Schema != gate.authority.protocol-4 || artifact.Scope != scope || artifact.Head != observation.head ||
		artifact.Decision.RequesterID != requesterID || artifact.Decision.RequestID != requestID ||
		artifact.Decision.FriendRequestDigest != requestDigest || artifact.ClientNonce != clientNonce ||
		!artifact.verifySignature(mailbox.friendDecisionHostKey) ||
		!time.UnixMilli(artifact.ExpiresAtMS).After(gate.clock()) {
		return errRelaySessionDenied
	}
	if err := gate.authorityTransaction(held, check); err != nil {
		return err
	}
	if signedUntil := time.UnixMilli(artifact.ExpiresAtMS); signedUntil.Before(deadline) {
		deadline = signedUntil
	}
	handoff, cancel := context.WithDeadline(held, deadline)
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	return send(handoff, artifact)
}
