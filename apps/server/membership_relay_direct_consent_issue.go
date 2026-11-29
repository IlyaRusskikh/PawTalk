package main

import (
	"context"
	"database/sql"
	"errors"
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
	if !pair.valid() || !actorMatches || window.challengeEnds.After(contact.ExpiresAt) {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	response, err := relaypolicy.ReadFriendResolutionRecord(ctx, tx, scope, key)
	if err != nil || response.Sequence == 0 || !response.Acknowledged || !now.Before(response.ExpiresAt) ||
		window.challengeEnds.After(response.ExpiresAt) {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	for _, participant := range []*relayDirectRoutePairParticipant{&first, &second} {
		roster, err := loadRelayRoster(ctx, tx, scope, participant.Device.ProfileID)
		if err != nil || roster.quarantined {
			return relayDirectConsentTerms{}, errRelayDirectRouteDenied
		}
		participant.RosterHead = roster.head
	}
	if actor != first && actor != second {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	current, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable)
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	var record relayDirectConsentRecord
	if present {
		record, err = loadRelayDirectConsent(ctx, tx, pair)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return relayDirectConsentTerms{}, err
		}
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
