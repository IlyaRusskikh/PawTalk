package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The public dispatch remains inert until the separate F7 qualification flag
// is enabled. The Host signs a type-neutral lease only after checking its
// pinned authority and exact holder basis. The Server rechecks the live submit session and
// commits the capability under its protected writer and current Host fence.
func (mailbox relayDeviceMailbox) issueFriendDecisionV7HolderCapability(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID, requestDigest string,
	genesis json.RawMessage, holderID, bearer, nonce string,
	requestedExpiry time.Time) (relayFriendDecisionV7HolderLease, error) {
	var denied relayFriendDecisionV7HolderLease
	if ctx == nil || ctx.Err() != nil || mailbox.gate == nil ||
		mailbox.gate.authority.protocol != 8 || !mailbox.friendDecisionV7Qualified ||
		!mailbox.qualifiedOpaqueFriendCapacityBase() || mailbox.friendRequests == nil ||
		mailbox.friendDecisionV7LeaseQuery == nil || len(mailbox.friendDecisionHostKey) != 32 ||
		mailbox.friendDecisionV7BrokerExchange == nil ||
		!mailbox.friendDecisionHostScope.valid() || binding == [32]byte{} ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) ||
		!validHexID(requestDigest, 64) || !validHexID(holderID, 64) ||
		!validHexID(nonce, 64) || len(genesis) < 2 || len(genesis) > 2048 ||
		!json.Valid(genesis) || !requestedExpiry.Equal(time.UnixMilli(requestedExpiry.UnixMilli())) {
		return denied, errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := mailbox.friendDecisionHostScope
	if scope.Project != gate.project || scope.RelayID != gate.authority.scope.RelayID ||
		scope.GenerationID != gate.authority.scope.GenerationID {
		return denied, errRelaySessionDenied
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return denied, err
	}
	defer release()
	// The actual recipient profile is part of the signed request commitment.
	// Read it under the same Host fence before asking Host to sign a route.
	var recipientID string
	if err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		current, _, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || current.RequestDigest != requestDigest || current.Phase != "ACTIVE" {
			return errRelaySessionDenied
		}
		recipientID = current.RecipientID
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID != requesterID {
			return errRelaySessionDenied
		}
		device, grant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			gate.authority.scope, requesterID, requestID, recipientID)
		if err != nil || session.Claim.DeviceID != device || session.GrantID != grant {
			return errRelaySessionDenied
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	}); err != nil {
		return denied, errRelaySessionDenied
	}
	physicalBroker, ok := mailbox.broker.(*embeddedRelayBroker)
	if !ok || gate.confirmRelayV2LiveBrokerStatusV8(held, observation.head,
		physicalBroker, mailbox.friendDecisionV7BrokerExchange) != nil {
		return denied, errRelaySessionDenied
	}
	lease, err := mailbox.friendDecisionV7LeaseQuery(held, observation.head,
		requesterID, requestID, requestDigest, genesis, holderID, bearer, nonce)
	if err != nil || !lease.verifySignature(mailbox.friendDecisionHostKey, gate.clock().UnixMilli()) ||
		lease.Head != observation.head || lease.Scope != scope {
		return denied, errRelaySessionDenied
	}
	operation, err := randomHex(32)
	if err != nil {
		return denied, err
	}
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		// Recheck session inside the writer transaction. The Host lease alone
		// cannot confer a sender grant or override a changed roster.
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID != requesterID {
			return errRelaySessionDenied
		}
		device, grant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			gate.authority.scope, requesterID, requestID, recipientID)
		if err != nil || session.Claim.DeviceID != device || session.GrantID != grant {
			return errRelaySessionDenied
		}
		return recordFriendDecisionV7HolderCapability(ctx, tx, gate.authority, scope,
			lease, mailbox.friendDecisionHostKey, genesis, device, grant, bearer,
			requestedExpiry, gate.clock(), *mailbox.opaqueFriendLimits)
	})
	if err != nil || !requestedExpiry.After(gate.clock()) {
		return denied, errRelaySessionDenied
	}
	return lease, nil
}
