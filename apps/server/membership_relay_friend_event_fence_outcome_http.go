package main

import (
	"context"
	"database/sql"

	"pawtalk/server/internal/relaypolicy"
)

// The terminal query has one wire shape for every pre-accept event. A Client
// never supplies a semantic kind or a holder list. This route remains closed
// in the stock launch because its separate result qualifier defaults to false.
func (mailbox relayDeviceMailbox) friendEventFenceOutcomeHTTPEnabled() bool {
	return mailbox.gate != nil && mailbox.gate.authority.protocol == 8 &&
		mailbox.friendDecisionV7Qualified && mailbox.friendEventFenceOutcomeQualified &&
		mailbox.friendDecisionHostObservationEnabled() &&
		mailbox.friendEventFenceHostExchange != nil
}

func (mailbox relayDeviceMailbox) friendEventFenceRequestDigest(ctx context.Context,
	observation verifiedRelayHostObservation, binding [32]byte, credential, requesterID,
	requestID string) (string, error) {
	var denied string
	gate := mailbox.gate
	if gate == nil || gate.runtime == nil || credential == "" {
		return denied, errRelaySessionDenied
	}
	var digest string
	err := gate.authorityTransaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if verifyCommunityDisclosureScopeSnapshot(ctx, tx, mailbox.friendDecisionHostScope) != nil ||
			gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation) != nil {
			return errRelaySessionDenied
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil || session.Claim.ProfileID != requesterID {
			return errRelaySessionDenied
		}
		decision, _, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx,
			gate.authority.scope, requesterID, requestID)
		if err != nil || decision.Phase != "ACTIVE" || !validHexID(decision.RequestDigest, 64) {
			return errRelaySessionDenied
		}
		device, grant, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
			gate.authority.scope, requesterID, requestID, decision.RecipientID)
		if err != nil || session.Claim.DeviceID != device || session.GrantID != grant ||
			gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation) != nil {
			return errRelaySessionDenied
		}
		digest = decision.RequestDigest
		return nil
	})
	if err != nil {
		return denied, errRelaySessionDenied
	}
	return digest, nil
}

func (mailbox relayDeviceMailbox) observeFriendEventFenceOutcomeHTTP(ctx context.Context,
	binding [32]byte, credential, requesterID, requestID, eventDigest, clientNonce string,
	send func(context.Context, friendEventFenceOutcome) error) error {
	if ctx == nil || ctx.Err() != nil || !mailbox.friendEventFenceOutcomeHTTPEnabled() ||
		binding == [32]byte{} || credential == "" || send == nil ||
		!validHexID(requesterID, 64) || !validHexID(requestID, 64) ||
		!validHexID(eventDigest, 64) || !validHexID(clientNonce, 64) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	first, observed, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return errRelaySessionDenied
	}
	requestDigest, err := mailbox.friendEventFenceRequestDigest(first, observed,
		binding, credential, requesterID, requestID)
	release()
	if err != nil {
		return errRelaySessionDenied
	}
	var attestation relayFriendDecisionHostAttestation
	err = mailbox.observeFriendDecisionHost(ctx, binding, credential,
		requesterID, requestID, requestDigest, clientNonce,
		func(handoff context.Context, signed relayFriendDecisionHostAttestation) error {
			if handoff.Err() != nil {
				return errRelaySessionDenied
			}
			attestation = signed
			return nil
		})
	if err != nil || attestation.Schema != 4 || attestation.Lineage == nil ||
		attestation.Decision.Phase != "ACTIVE" {
		return errRelaySessionDenied
	}
	_, outcome, err := mailbox.observeFriendEventFenceCompleteOutcome(ctx, binding, credential,
		requesterID, requestID, eventDigest, clientNonce, attestation.Lineage,
		mailbox.friendEventFenceHostExchange)
	if err != nil || outcome.Head != attestation.Head ||
		!friendDecisionLineageEqual(outcome.Lineage, attestation.Lineage) ||
		outcome.ClientNonce != clientNonce ||
		outcome.CurrentDecisionHeadDigest != attestation.Decision.HeadDigest {
		return errRelaySessionDenied
	}
	// Hold the current F and the exact requester basis through the HTTP write.
	// A stale signed COMPLETE artifact cannot be handed off after a transition.
	handoff, current, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return errRelaySessionDenied
	}
	defer release()
	if current.head != outcome.Head {
		return errRelaySessionDenied
	}
	digest, err := mailbox.friendEventFenceRequestDigest(handoff, current,
		binding, credential, requesterID, requestID)
	if err != nil || digest != requestDigest || handoff.Err() != nil ||
		!outcome.verify(mailbox.friendDecisionHostKey, gate.clock().UnixMilli()) {
		return errRelaySessionDenied
	}
	return send(handoff, outcome)
}
