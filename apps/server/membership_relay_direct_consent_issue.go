package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Offer timing and the challenge come from the trusted issuer. A first-contact
// response is transport evidence only. It never supplies either consent.
type relayDirectConsentIssueWindow struct {
	challenge                            string
	challengeEnds, leaseEnds, policyEnds time.Time
}

func (publisher relayDirectConsentPublisher) prepareSettledConsentOffer(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, key relaypolicy.FriendRequestInboxKey, window relayDirectConsentIssueWindow,
) (relayDirectConsentTerms, error) {
	if publisher.gate == nil || tx == nil || !validHexID(window.challenge, 64) ||
		!publisher.limits.valid(publisher.gate.authority.maxRows) {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	scope := publisher.gate.authority.scope
	contact, err := relaypolicy.ReadFriendResolutionRoute(ctx, tx, scope, now, key)
	if err != nil {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	// Derive both participants and all authority fences from the same snapshot.
	first := relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{contact.RequesterID, contact.RequesterDeviceID},
		GrantID: contact.RequesterGrantID}
	second := relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{contact.ResponderID, contact.ResponderDeviceID},
		GrantID: contact.ResponderGrantID}
	if first.Device.ProfileID > second.Device.ProfileID {
		first, second = second, first
	}
	pair := relayDirectConsentPair{scope, first.Device, second.Device}
	actorMatches := actor.Device == first.Device && actor.GrantID == first.GrantID ||
		actor.Device == second.Device && actor.GrantID == second.GrantID
	if !pair.valid() || !actorMatches {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	response, err := relaypolicy.ReadFriendResolutionRecord(ctx, tx, scope, key)
	if err != nil || response.Sequence == 0 || !response.Acknowledged || !now.Before(response.ExpiresAt) {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	for _, participant := range []*relayDirectRoutePairParticipant{&first, &second} {
		roster, err := loadRelayRoster(ctx, tx, scope, participant.Device.ProfileID)
		if err != nil || roster.quarantined {
			return relayDirectConsentTerms{}, errRelayDirectRouteDenied
		}
		participant.RosterHead = roster.head
		grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), participant.Device.ProfileID, participant.GrantID)
		if err != nil {
			return relayDirectConsentTerms{}, errRelayDirectRouteDenied
		}
		window.leaseEnds = earlierRelayDeadline(window.leaseEnds, time.UnixMilli(grantExpiry))
	}
	window.challengeEnds = earlierRelayDeadline(window.challengeEnds, earlierRelayDeadline(contact.ExpiresAt, response.ExpiresAt))
	window.challengeEnds = earlierRelayDeadline(window.challengeEnds, window.leaseEnds.Add(-time.Millisecond))
	if actor != first && actor != second {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	current, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	record, err := readOptionalRelayDirectConsent(ctx, tx, pair)
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	if err := requireRelayDirectConsentContact(ctx, tx, pair, key, record.fence); err != nil {
		return relayDirectConsentTerms{}, err
	}
	terms := relayDirectConsentTerms{
		route: relayVerifiedDirectRoutePairConsent{
			Scope: scope, First: first, Second: second, ExpectedRevisions: [2]int64{current[0].Revision, current[1].Revision},
			ExpiresAtMS: window.leaseEnds.UnixMilli(), PolicyExpiresAtMS: window.policyEnds.UnixMilli(),
		},
		challenge: window.challenge, challengeExpires: window.challengeEnds.UnixMilli(), fence: record.fence,
	}
	if record.confirmations == 3 || record.confirmations != 0 &&
		(record.challenge == terms.challenge || record.challengeEnds > now.UnixMilli()) {
		// The issuer republishes the original offer by digest while it is
		// current. Constructing a new offer cannot replace that consent.
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	if err := publisher.verifyTerms(ctx, tx, now, pair, terms); err != nil {
		return relayDirectConsentTerms{}, err
	}
	return terms, nil
}

func readOptionalRelayDirectConsent(ctx context.Context, tx *sql.Tx, pair relayDirectConsentPair) (relayDirectConsentRecord, error) {
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable)
	if err != nil || !present {
		return relayDirectConsentRecord{}, err
	}
	record, err := loadRelayDirectConsent(ctx, tx, pair)
	if errors.Is(err, sql.ErrNoRows) {
		return relayDirectConsentRecord{}, nil
	}
	return record, err
}

type relayDirectConsentIssueReply struct {
	Digest               string `json:"digest"`
	PeerProfileID        string `json:"peerProfileId"`
	PeerDeviceID         string `json:"peerDeviceId"`
	ChallengeExpiresAtMS int64  `json:"challengeExpiresAtMs"`
	RouteExpiresAtMS     int64  `json:"routeExpiresAtMs,omitempty"`
}

func (mailbox relayDeviceMailbox) issueDirectConsentHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.directConsentIssueHTTPEnabled() || !validHexID(request.requesterID, 64) || !validHexID(request.requestID, 64) {
		return errRelayDirectRouteDenied
	}
	gate, policy := mailbox.gate, mailbox.directConsent
	publisher := relayDirectConsentPublisher{gate: gate, limits: policy.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	challenge, err := randomHex(32)
	if err != nil {
		return err
	}
	issuedAt := gate.clock()
	window := relayDirectConsentIssueWindow{challenge: challenge,
		challengeEnds: issuedAt.Add(policy.limits.challengeTTL), leaseEnds: issuedAt.Add(policy.limits.maxLease),
		policyEnds: issuedAt.Add(policy.limits.maxLease)}
	key := relaypolicy.FriendRequestInboxKey{RequesterID: request.requesterID, RequestID: request.requestID}
	var result relayDirectConsentIssueReply
	var deadline time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		now := gate.clock()
		actor, sessionExpiry, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil || sessionExpiry <= now.UnixMilli() {
			return errRelayDirectRouteDenied
		}
		deadline = time.UnixMilli(sessionExpiry)
		previous, err := loadRelayDirectConsentOffer(ctx, tx, gate.authority.scope, key)
		if err == nil {
			priorDeadline, err := mailbox.reusableConsentOffer(ctx, tx, now, actor, previous)
			if err != nil {
				return err
			}
			if !priorDeadline.IsZero() {
				result = directConsentOfferReply(previous.Terms, previous.Digest, actor)
				deadline = earlierRelayDeadline(deadline, priorDeadline)
				return errRelayDirectConsentUnchanged
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if gate.pausedIngress != nil {
			return errRelayIngressPaused
		}
		terms, err := publisher.prepareSettledConsentOffer(ctx, tx, now, actor, key, window)
		if err != nil {
			return err
		}
		digest, err := terms.digest(policy.limits.policy)
		if err != nil {
			return err
		}
		if _, err := storeRelayDirectConsentOffer(ctx, tx, key, terms, digest, policy.maxOffers, now); err != nil {
			return err
		}
		result = directConsentOfferReply(terms, digest, actor)
		deadline = earlierRelayDeadline(deadline, time.UnixMilli(terms.challengeExpires))
		return nil
	})
	if err != nil && !errors.Is(err, errRelayDirectConsentUnchanged) {
		return err
	}
	remaining := deadline.Sub(gate.clock())
	if remaining <= 0 || !validHexID(result.Digest, 64) {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, remaining)
	defer cancel()
	if !request.includeRouteExpiry {
		result.RouteExpiresAtMS = 0
	}
	return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
}

// A historical offer may outlive the challenge if both halves still own the
// installed permissions. An old request never crosses a revocation fence.
// A zero deadline allows a new challenge for an expired pending offer only.
func (mailbox relayDeviceMailbox) reusableConsentOffer(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, previous relayDirectConsentOffer,
) (time.Time, error) {
	terms := previous.Terms
	if actor != terms.route.First && actor != terms.route.Second {
		return time.Time{}, errRelayDirectRouteDenied
	}
	publisher := relayDirectConsentPublisher{gate: mailbox.gate, limits: mailbox.directConsent.limits}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil || digest != previous.Digest {
		return time.Time{}, errRelayDirectRouteDenied
	}
	pair := terms.pair()
	record, err := readOptionalRelayDirectConsent(ctx, tx, pair)
	if err != nil || record.fence != terms.fence || record.digest != "" && record.digest != digest {
		return time.Time{}, errRelayDirectRouteDenied
	}
	if record.confirmations == 3 {
		status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, digest, actor)
		if err != nil || !status.Active {
			return time.Time{}, errRelayDirectRouteDenied
		}
		return time.UnixMilli(status.ExpiresAtMS), nil
	}
	if terms.challengeExpires <= now.UnixMilli() {
		return time.Time{}, nil
	}
	if err := publisher.verifyTerms(ctx, tx, now, pair, terms); err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(terms.challengeExpires), nil
}

func directConsentOfferReply(terms relayDirectConsentTerms, digest string, actor relayDirectRoutePairParticipant) relayDirectConsentIssueReply {
	peer := terms.route.First.Device
	if peer == actor.Device {
		peer = terms.route.Second.Device
	}
	return relayDirectConsentIssueReply{Digest: digest, PeerProfileID: peer.ProfileID, PeerDeviceID: peer.DeviceID,
		ChallengeExpiresAtMS: terms.challengeExpires, RouteExpiresAtMS: terms.route.ExpiresAtMS}
}
