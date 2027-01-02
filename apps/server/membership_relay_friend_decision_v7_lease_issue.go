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

// The public dispatch remains inert until the separate F7 qualification flag
// is enabled. The Host signs a type-neutral lease only after checking its
// pinned authority and exact holder basis. The Server rechecks the live submit session and
// commits the capability under its protected writer and current Host fence.
type relayFriendDecisionV7HolderRequest struct {
	RecipientDeviceID string `json:"recipientDeviceId"`
	OpaqueBearer      string `json:"opaqueBearer"`
	ClientNonce       string `json:"clientNonce"`
}

type relayFriendDecisionV7BatchIssue struct {
	Leases        []relayFriendDecisionV7HolderLease `json:"leases"`
	CommittedHead relayHostAuthorityHead             `json:"committedHead"`
}

func collectFriendDecisionV7HolderLeases(holders []relayFriendDecisionV7HolderRequest,
	confirm func() error,
	query func(relayFriendDecisionV7HolderRequest) (relayFriendDecisionV7HolderLease, error),
) ([]relayFriendDecisionV7HolderLease, error) {
	if len(holders) < 1 || len(holders) > 17 || confirm == nil || query == nil {
		return nil, errRelaySessionDenied
	}
	leases := make([]relayFriendDecisionV7HolderLease, 0, len(holders))
	for _, holder := range holders {
		if confirm() != nil {
			return nil, errRelaySessionDenied
		}
		lease, err := query(holder)
		if err != nil {
			return nil, errRelaySessionDenied
		}
		leases = append(leases, lease)
	}
	return leases, nil
}

func validFriendDecisionV7LeaseBatch(leases []relayFriendDecisionV7HolderLease,
	holders []relayFriendDecisionV7HolderRequest, head relayHostAuthorityHead,
	scope relayCommunityAuthorityScope, requesterID, requestID, requestDigest string,
	hostKey ed25519.PublicKey, nowMS int64) bool {
	if len(holders) < 1 || len(holders) > 17 || len(leases) != len(holders) {
		return false
	}
	for index, lease := range leases {
		holder := holders[index]
		digest, err := opaqueFriendBearerDigest(holder.OpaqueBearer)
		if err != nil || lease.CapabilityDigest != hex.EncodeToString(digest[:]) {
			return false
		}
		if !lease.verifySignature(hostKey, nowMS) || lease.Head != head || lease.Scope != scope ||
			lease.Budget.AudienceCount != len(holders) ||
			lease.Decision.RequesterID != requesterID || lease.Decision.RequestID != requestID ||
			lease.Decision.FriendRequestDigest != requestDigest ||
			lease.Holder.DeviceID != holder.RecipientDeviceID ||
			lease.ClientNonce != holder.ClientNonce ||
			index > 0 && (lease.Decision != leases[0].Decision ||
				lease.Lineage != leases[0].Lineage || lease.Budget != leases[0].Budget) {
			return false
		}
	}
	return true
}

func (mailbox relayDeviceMailbox) issueFriendDecisionV7HolderCapabilities(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID, requestDigest string,
	genesis json.RawMessage, holders []relayFriendDecisionV7HolderRequest,
	requestedExpiry time.Time) (relayFriendDecisionV7BatchIssue, error) {
	var denied relayFriendDecisionV7BatchIssue
	if ctx == nil || ctx.Err() != nil || mailbox.gate == nil ||
		mailbox.gate.authority.protocol != 8 || !mailbox.friendDecisionV7Qualified ||
		!mailbox.qualifiedOpaqueFriendCapacityBase() || mailbox.friendRequests == nil ||
		mailbox.friendDecisionV7LeaseQuery == nil || len(mailbox.friendDecisionHostKey) != 32 ||
		mailbox.friendDecisionV7BrokerExchange == nil ||
		!mailbox.friendDecisionHostScope.valid() || binding == [32]byte{} ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) ||
		!validHexID(requestDigest, 64) || len(holders) < 1 || len(holders) > 17 ||
		len(genesis) < 2 || len(genesis) > 2048 ||
		!json.Valid(genesis) || !requestedExpiry.Equal(time.UnixMilli(requestedExpiry.UnixMilli())) {
		return denied, errRelaySessionDenied
	}
	previous := ""
	bearers, nonces := make(map[string]bool, len(holders)), make(map[string]bool, len(holders))
	for _, holder := range holders {
		if !validHexID(holder.RecipientDeviceID, 64) || holder.RecipientDeviceID <= previous ||
			!validHexID(holder.ClientNonce, 64) || bearers[holder.OpaqueBearer] ||
			nonces[holder.ClientNonce] {
			return denied, errRelaySessionDenied
		}
		if _, err := opaqueFriendBearerDigest(holder.OpaqueBearer); err != nil {
			return denied, errRelaySessionDenied
		}
		previous = holder.RecipientDeviceID
		bearers[holder.OpaqueBearer], nonces[holder.ClientNonce] = true, true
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
	if !ok {
		return denied, errRelaySessionDenied
	}
	// Each Host lease query consumes exactly one fresh broker-status receipt.
	// Keep one observed authority head and one later SQLite transition.
	leases, err := collectFriendDecisionV7HolderLeases(holders,
		func() error {
			return gate.confirmRelayV2LiveBrokerStatusV8(held, observation.head,
				physicalBroker, mailbox.friendDecisionV7BrokerExchange)
		}, func(holder relayFriendDecisionV7HolderRequest) (relayFriendDecisionV7HolderLease, error) {
			return mailbox.friendDecisionV7LeaseQuery(held, observation.head,
				requesterID, requestID, requestDigest, genesis, holder.RecipientDeviceID,
				holder.OpaqueBearer, holder.ClientNonce)
		})
	if err != nil {
		return denied, errRelaySessionDenied
	}
	if !validFriendDecisionV7LeaseBatch(leases, holders, observation.head, scope,
		requesterID, requestID, requestDigest, mailbox.friendDecisionHostKey,
		gate.clock().UnixMilli()) {
		return denied, errRelaySessionDenied
	}
	operation, err := randomHex(32)
	if err != nil {
		return denied, err
	}
	committedHead, err := gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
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
		for index, lease := range leases {
			if err := recordFriendDecisionV7HolderCapabilityInBatch(ctx, tx, gate.authority, scope,
				lease, mailbox.friendDecisionHostKey, genesis, device, grant,
				holders[index].OpaqueBearer, requestedExpiry, gate.clock(),
				*mailbox.opaqueFriendLimits, index > 0); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || !requestedExpiry.After(gate.clock()) {
		return denied, errRelaySessionDenied
	}
	return relayFriendDecisionV7BatchIssue{Leases: leases, CommittedHead: committedHead}, nil
}
