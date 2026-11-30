package main

import (
	"context"
	"database/sql"
	"net/http"
	"time"
)

type relayDirectConsentRefreshRosterReply struct {
	Roster relayRosterProof   `json:"roster"`
	Chain  []relayRosterProof `json:"chain"`
}

// Disclosure is restricted to the exact peer of an unrevoked consent. The
// caller needs a current signed device session even if the previous delivery
// revisions have been suspended by a roster change.
func (mailbox relayDeviceMailbox) directConsentRefreshRosterHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if request.op != "getDirectConsentRefreshRoster" || !mailbox.directConsentIssueHTTPEnabled() ||
		!validHexID(request.digest, 64) || !validHexID(request.knownHead, 64) ||
		request.knownRevision < 1 || request.knownRevision > relayHostSafeInteger {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()

	var result relayDirectConsentRefreshRosterReply
	var checkedAt, deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		actor, sessionExpiry, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		checkedAt = gate.clock()
		state, err := publisher.readSamePairConsentRefreshState(ctx, tx, checkedAt, actor, request.digest)
		if err != nil {
			return err
		}
		peer := state.rosters[0]
		if state.route.First == actor {
			peer = state.rosters[1]
		}
		chain, err := friendTargetRosterChain(ctx, tx, gate.authority.scope, peer, request.knownRevision, request.knownHead)
		if err != nil {
			return errRelayDirectRouteDenied
		}
		result = relayDirectConsentRefreshRosterReply{Roster: peer.proof, Chain: chain}
		deadline = earlierRelayDeadline(state.deadline, time.UnixMilli(sessionExpiry))
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoffAt := gate.clock()
	if handoffAt.UnixMilli() < checkedAt.UnixMilli() || !handoffAt.Before(deadline) {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(handoffAt))
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
}
