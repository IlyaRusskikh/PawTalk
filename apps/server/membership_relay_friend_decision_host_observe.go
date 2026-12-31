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
func (mailbox relayDeviceMailbox) observeFriendDecisionHost(ctx context.Context, binding [32]byte,
	credential, requesterID, requestID, requestDigest, clientNonce string,
	send func(context.Context, relayFriendDecisionHostAttestation) error) error {
	if mailbox.gate == nil || (mailbox.gate.authority.protocol != 5 && mailbox.gate.authority.protocol != 6) || mailbox.friendRequests == nil ||
		mailbox.friendDecisionHostObserve == nil || len(mailbox.friendDecisionHostKey) != 32 ||
		binding == [32]byte{} || send == nil || !validHexID(requesterID, 64) ||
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
		if err != nil || session.Claim.ProfileID == requesterID {
			return errRelaySessionDenied
		}
		now := gate.clock()
		address, until, err := relaypolicy.ReadPublishedFriendRequestAddress(ctx, tx, gate.authority.scope, now,
			relaypolicy.FriendRequestDeliveryTarget{RequesterID: requesterID, RequestID: requestID,
				RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}, session.GrantID)
		if err != nil {
			return errRelaySessionDenied
		}
		current, raw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, gate.authority.scope,
			requesterID, requestID)
		if err != nil || current.RecipientID != session.Claim.ProfileID ||
			current.RequestDigest != requestDigest {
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
		var signal relaySignalIdentityProof
		if json.Unmarshal([]byte(address.SenderSignalProof), &signal) != nil ||
			signal.ProfileID != requesterID || signal.DeviceID != address.RequesterDeviceID {
			return errRelaySessionDenied
		}
		roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, requesterID)
		if err != nil || roster.quarantined || roster.proof.Record.ExpiresMS <= now.UnixMilli() {
			return errRelaySessionDenied
		}
		if _, err := resolveFriendRequestSenderProof(signal, address, roster, now); err != nil {
			return errRelaySessionDenied
		}
		requesterUntil, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(),
			requesterID, address.RequesterGrantID)
		if err != nil {
			return errRelaySessionDenied
		}
		deadline = time.UnixMilli(min(until.UnixMilli(), session.ExpiresMS,
			requesterUntil, roster.proof.Record.ExpiresMS, commitment.ExpiresAtMS))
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
