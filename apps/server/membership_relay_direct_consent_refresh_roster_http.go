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
	return mailbox.directConsentRefreshReadHTTP(ctx, controller, binding, credential, reply,
		func(ctx context.Context, tx *sql.Tx, publisher relayDirectConsentPublisher, checkedAt time.Time, actor relayDirectRoutePairParticipant) (any, time.Time, error) {
			state, err := publisher.readSamePairConsentRefreshState(ctx, tx, checkedAt, actor, request.digest)
			if err != nil {
				return nil, time.Time{}, err
			}
			peer := state.rosters[0]
			if state.route.First == actor {
				peer = state.rosters[1]
			}
			chain, err := friendTargetRosterChain(ctx, tx, publisher.gate.authority.scope, peer, request.knownRevision, request.knownHead)
			if err != nil {
				return nil, time.Time{}, errRelayDirectRouteDenied
			}
			return relayDirectConsentRefreshRosterReply{Roster: peer.proof, Chain: chain}, state.deadline, nil
		})
}

// Read-only refresh control responses do not grant use of the historical
// route. Hold the same host fence through authentication, read and handoff.
func (mailbox relayDeviceMailbox) directConsentRefreshReadHTTP(ctx context.Context, controller *http.ResponseController,
	binding [32]byte, credential string, reply func(any) error,
	read func(context.Context, *sql.Tx, relayDirectConsentPublisher, time.Time, relayDirectRoutePairParticipant) (any, time.Time, error),
) error {
	gate := mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()

	var result any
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
		result, deadline, err = read(ctx, tx, publisher, checkedAt, actor)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(deadline, time.UnixMilli(sessionExpiry))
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
