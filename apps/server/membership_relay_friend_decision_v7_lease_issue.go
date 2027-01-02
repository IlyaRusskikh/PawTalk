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

// Reconcile only the exact, complete batch that was already committed. A
// partial marker set is never interpreted as permission to issue the rest.
func readCommittedFriendDecisionV7HolderBatch(ctx context.Context, tx *sql.Tx,
	scope relayCommunityAuthorityScope, current relayHostAuthorityHead,
	holders []relayFriendDecisionV7HolderRequest, genesis json.RawMessage,
	requesterID, requestID, requestDigest string, hostKey ed25519.PublicKey,
	requestedExpiry time.Time, now time.Time) (relayFriendDecisionV7BatchIssue, bool, error) {
	var denied relayFriendDecisionV7BatchIssue
	policyScope := relaypolicy.FriendCodeScope{RelayID: scope.RelayID, GenerationID: scope.GenerationID}
	decision, originalRaw, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, policyScope, requesterID, requestID)
	if err != nil || decision.Phase != "ACTIVE" || decision.RequestDigest != requestDigest ||
		!requestedExpiry.After(now) {
		return denied, false, errRelaySessionDenied
	}
	leases := make([]relayFriendDecisionV7HolderLease, 0, len(holders))
	found := 0
	for _, holder := range holders {
		digest, err := opaqueFriendBearerDigest(holder.OpaqueBearer)
		if err != nil {
			return denied, false, errRelaySessionDenied
		}
		present, err := relaypolicy.FriendDecisionV7LeaseMarkerPresent(ctx, tx, policyScope, digest)
		if err != nil {
			return denied, false, errRelaySessionDenied
		}
		if !present {
			continue
		}
		found++
		raw, savedGenesis, err := relaypolicy.ReadFriendDecisionV7LeaseMarker(ctx, tx, policyScope, digest)
		if err != nil || savedGenesis != string(genesis) {
			return denied, false, errRelaySessionDenied
		}
		var lease relayFriendDecisionV7HolderLease
		if json.Unmarshal([]byte(raw), &lease) != nil {
			return denied, false, errRelaySessionDenied
		}
		if decision.RequesterID != lease.Decision.RequesterID ||
			decision.RequestID != lease.Decision.RequestID ||
			decision.RequestDigest != lease.Decision.FriendRequestDigest ||
			decision.RecipientID != lease.Decision.RecipientID ||
			decision.CurrentDeviceID != lease.Decision.CurrentDeviceID ||
			decision.Epoch != lease.Decision.Epoch || decision.HeadDigest != lease.Decision.HeadDigest ||
			decision.PendingDigest != lease.Decision.PendingDigest ||
			decision.AckDigest != lease.Decision.AckDigest || decision.ClosedAtMS != lease.Decision.ClosedAtMS {
			return denied, false, errRelaySessionDenied
		}
		basis, until, err := readCurrentFriendDecisionV7LeaseBasis(ctx, tx, policyScope, decision,
			json.RawMessage(originalRaw), genesis, holder.RecipientDeviceID, holder.ClientNonce, now)
		if err != nil || basis != lease.Holder || requestedExpiry.UnixMilli() > until {
			return denied, false, errRelaySessionDenied
		}
		leases = append(leases, lease)
		var expiry, revoked int64
		if err := tx.QueryRowContext(ctx, `SELECT expires_at_ms,revoked_at_ms FROM main.relay_friend_opaque_capabilities
   WHERE relay_id=? AND generation_id=? AND secret_digest=? AND request_id=? AND sender_id=?
   AND recipient_id=? AND recipient_device_id=?`, scope.RelayID, scope.GenerationID, digest[:],
			requestID, requesterID, lease.Decision.RecipientID, holder.RecipientDeviceID).Scan(&expiry, &revoked); err != nil ||
			revoked != 0 || expiry != requestedExpiry.UnixMilli() || expiry <= now.UnixMilli() {
			return denied, false, errRelaySessionDenied
		}
	}
	if found == 0 {
		return denied, false, nil
	}
	if found != len(holders) || !validFriendDecisionV7LeaseBatch(leases, holders,
		leases[0].Head, scope, requesterID, requestID, requestDigest, hostKey, now.UnixMilli()) ||
		current.Revision != leases[0].Head.Revision+1 || current.Operation == leases[0].Head.Operation ||
		current.Digest == leases[0].Head.Digest {
		return denied, false, errRelaySessionDenied
	}
	return relayFriendDecisionV7BatchIssue{Leases: leases, CommittedHead: current}, true, nil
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
	var replayed relayFriendDecisionV7BatchIssue
	var exactReplay bool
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
		replayed, exactReplay, err = readCommittedFriendDecisionV7HolderBatch(ctx, tx,
			scope, observation.head, holders, genesis, requesterID, requestID, requestDigest,
			mailbox.friendDecisionHostKey, requestedExpiry, gate.clock())
		if err != nil {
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
	if exactReplay {
		if err := gate.confirmRelayV2LiveBrokerStatusV8(held, observation.head,
			physicalBroker, mailbox.friendDecisionV7BrokerExchange); err != nil ||
			!requestedExpiry.After(gate.clock()) {
			return denied, errRelaySessionDenied
		}
		return replayed, nil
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
