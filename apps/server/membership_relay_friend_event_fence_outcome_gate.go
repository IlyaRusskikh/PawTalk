package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
)

// Private protocol-8 F7 gate. The Host signer key must come from the pinned
// launch, not from a Client request or Relay packet. No public HTTP operation
// calls this method until all-holder fanout and installed acceptance pass.
func (mailbox relayDeviceMailbox) observeFriendEventFenceCompleteOutcome(ctx context.Context,
	requesterID, requestID, eventDigest string,
	lineage *relayFriendDecisionHostLineage,
	exchange exchangeFriendEventFenceHost) (friendEventFenceProtectedRead, friendEventFenceOutcome, error) {
	var deniedRead friendEventFenceProtectedRead
	var deniedOutcome friendEventFenceOutcome
	gate := mailbox.gate
	scope := mailbox.friendDecisionHostScope
	if ctx == nil || ctx.Err() != nil || gate == nil || gate.authority.protocol != 8 ||
		!mailbox.friendDecisionV7Qualified || mailbox.friendRequests == nil ||
		len(mailbox.friendDecisionHostKey) != ed25519.PublicKeySize ||
		gate.runtime == nil || gate.runtime.store == nil ||
		gate.runtime.store.db != gate.authority.db || gate.runtime.scope != gate.authority.scope ||
		gate.runtime.authorityUncertain || gate.secret == [32]byte{} || gate.clock == nil ||
		exchange == nil || !scope.valid() || scope.Project != gate.project ||
		scope.RelayID != gate.authority.scope.RelayID ||
		scope.GenerationID != gate.authority.scope.GenerationID ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) ||
		!validHexID(eventDigest, 64) {
		return deniedRead, deniedOutcome, errFriendEventFenceOutcome
	}
	held, observed, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return deniedRead, deniedOutcome, errFriendEventFenceOutcome
	}
	defer release()
	// The caller's proposed lineage grants nothing. Host compares it with its
	// retained transition on both exchanges and signs the exact result; a
	// decision snapshot inside SQLite cannot select authority.
	if !lineage.valid(observed.head) {
		return deniedRead, deniedOutcome, errFriendEventFenceOutcome
	}
	read := func() (friendEventFenceProtectedRead, error) {
		var result friendEventFenceProtectedRead
		err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
			if verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil ||
				gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observed) != nil {
				return errFriendEventFenceOutcome
			}
			var readErr error
			result, readErr = inspectFriendEventFenceProtectedRead(ctx, tx,
				gate.authority.scope,
				requesterID, requestID, eventDigest, gate.clock())
			if readErr != nil || gate.authority.verifyHost(ctx, tx, gate.runtime,
				gate.project, observed) != nil {
				return errFriendEventFenceOutcome
			}
			return nil
		})
		if err != nil {
			return deniedRead, errFriendEventFenceOutcome
		}
		return result, nil
	}
	return exchangeFriendEventFenceLiveProtectedOutcome(held,
		gate.runtime.hostBinding(gate.project), scope, observed.head, lineage,
		requesterID, requestID, eventDigest, gate.secret,
		mailbox.friendDecisionHostKey, gate.clock, read, exchange)
}
