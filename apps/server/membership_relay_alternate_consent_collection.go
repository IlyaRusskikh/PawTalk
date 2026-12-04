package main

import (
	"context"
	"database/sql"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func (mailbox relayDeviceMailbox) verifyConsentCollectionAnchor(ctx context.Context, tx *sql.Tx, now time.Time,
	anchorDigest string, retained relayDirectRoutePairParticipant, targetDeviceID string, alternate bool,
) (relayDirectRoutePairParticipant, time.Time, error) {
	if alternate {
		return mailbox.verifyAlternateConsentAnchor(ctx, tx, now, anchorDigest, retained, targetDeviceID)
	}
	return mailbox.verifySiblingConsentAnchor(ctx, tx, now, anchorDigest, retained, targetDeviceID)
}

func consentCollectionOfferReply(offer relayDirectConsentOffer, actor relayDirectRoutePairParticipant, alternate bool) relaySiblingCollectionReply {
	terms := offer.Terms
	value := directConsentOfferReply(terms, offer.Digest, actor)
	reply := relaySiblingCollectionReply{State: "ready", relayDirectConsentIssueReply: &value}
	if alternate {
		ours, peer := terms.route.First, terms.route.Second
		if ours != actor {
			ours, peer = peer, ours
		}
		reply.LocalRosterHead, reply.PeerRosterHead = ours.RosterHead, peer.RosterHead
	}
	return reply
}

func alternateConsentOfferKey(row relaySiblingCollection) (relaypolicy.FriendRequestInboxKey, error) {
	digest, err := relayDirectConsentDigest("pawtalk-relay-alternate-offer-key-v1", row.AnchorDigest, row.AttemptID,
		row.Retained.Device.ProfileID, row.Retained.Device.DeviceID, row.Sibling.ProfileID, row.Sibling.DeviceID)
	if err != nil {
		return relaypolicy.FriendRequestInboxKey{}, err
	}
	return relaypolicy.FriendRequestInboxKey{RequesterID: row.Retained.Device.ProfileID, RequestID: relayDirectAlternateOfferPrefix + digest}, nil
}

// Invitation acceptance creates an inert offer. Either half must still pass
// the separate bilateral confirmation path against the sealed origin.
func (mailbox relayDeviceMailbox) storeAlternateConsentOffer(ctx context.Context, tx *sql.Tx, now time.Time,
	publisher relayDirectConsentPublisher, row relaySiblingCollection, target relayDirectRoutePairParticipant,
	anchorExpires time.Time, window relayDirectConsentIssueWindow,
) (relayDirectConsentOffer, error) {
	denied := relayDirectConsentOffer{}
	scope := publisher.gate.authority.scope
	if !row.Alternate || row.OfferDigest != "" || row.Sibling != target.Device || row.SiblingRoster != target.RosterHead ||
		!validHexID(window.challenge, 64) || checkPendingSiblingCollection(ctx, tx, scope, now, row) != nil {
		return denied, errRelayDirectRouteDenied
	}
	key, err := alternateConsentOfferKey(row)
	if err != nil {
		return denied, err
	}
	challenge, err := relayDirectConsentDigest("pawtalk-relay-alternate-consent-challenge-v1", key.RequestID, window.challenge)
	if err != nil {
		return denied, err
	}

	first, second := row.Retained, target
	if first.Device.ProfileID > second.Device.ProfileID {
		first, second = second, first
	}
	policyEnds := earlierRelayDeadline(window.policyEnds, anchorExpires)
	expires := earlierRelayDeadline(window.leaseEnds, policyEnds)
	for _, participant := range [2]relayDirectRoutePairParticipant{first, second} {
		grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), participant.Device.ProfileID, participant.GrantID)
		if err != nil {
			return denied, errRelayDirectRouteDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, participant.Device.ProfileID)
		if err != nil || roster.quarantined || roster.head != participant.RosterHead {
			return denied, errRelayDirectRouteDenied
		}
		expires = earlierRelayDeadline(expires, time.UnixMilli(min(grantExpiry, roster.proof.Record.ExpiresMS)))
	}
	terms := relayDirectConsentTerms{
		route: relayVerifiedDirectRoutePairConsent{Scope: scope, First: first, Second: second,
			ExpiresAtMS: expires.UnixMilli(), PolicyExpiresAtMS: policyEnds.UnixMilli()},
		challenge: challenge, challengeExpires: earlierRelayDeadline(window.challengeEnds, expires.Add(-time.Millisecond)).UnixMilli(),
	}
	if err := publisher.verifyTerms(ctx, tx, now, terms.pair(), terms); err != nil {
		return denied, err
	}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		return denied, err
	}
	changed, err := storeRelayDirectConsentOffer(ctx, tx, key, terms, digest, mailbox.directConsent.maxOffers, now)
	if err != nil || !changed {
		return denied, errRelayDirectRouteDenied
	}
	return relayDirectConsentOffer{Key: key, Terms: terms, Digest: digest}, nil
}

// A foreground lookup only observes the invitation that was explicitly issued.
func (mailbox relayDeviceMailbox) lookupAlternateConsentRequest(ctx context.Context, tx *sql.Tx, now time.Time,
	retained relayDirectRoutePairParticipant, request relayMailboxHTTPRequest,
) (relaySiblingCollectionReply, time.Time, error) {
	denied := relaySiblingCollectionReply{}
	scope := mailbox.gate.authority.scope
	row, err := loadRelaySiblingCollection(ctx, tx, scope, request.attemptID)
	if err != nil || !row.Alternate || row.AnchorDigest != request.anchorDigest || row.Retained != retained ||
		row.Sibling.DeviceID != request.siblingDeviceID || row.ExpiresAtMS <= now.UnixMilli() {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	opposite, anchorExpires, err := mailbox.verifyAlternateConsentAnchor(ctx, tx, now, row.AnchorDigest, retained, row.Sibling.DeviceID)
	if err != nil || opposite.Device.ProfileID != row.Sibling.ProfileID || opposite.RosterHead != row.SiblingRoster {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	witnesses, _, witnessEnds, err := mailbox.temporarySiblingWitnesses(ctx, tx, now, retained, opposite, row.Sibling, true)
	if err != nil || !sameSiblingWitnesses(row.TemporaryWitnesses, witnesses) {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	if witnesses != nil {
		anchorExpires = earlierRelayDeadline(anchorExpires, witnessEnds)
	}
	rowEnds := earlierRelayDeadline(anchorExpires, time.UnixMilli(row.ExpiresAtMS))
	if row.OfferDigest == "" {
		if err := checkPendingSiblingCollection(ctx, tx, scope, now, row); err != nil {
			return denied, time.Time{}, err
		}
		return relaySiblingCollectionReply{State: "pending", ExpiresAtMS: rowEnds.UnixMilli()}, rowEnds, nil
	}

	offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, row.OfferDigest)
	if err != nil || offer.Terms.challengeExpires <= now.UnixMilli() {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	sealed, err := loadAlternateConsentCollectionForOffer(ctx, tx, scope, offer)
	if err != nil || !sameSiblingCollection(sealed, row) {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	expires, err := mailbox.reusableConsentOffer(ctx, tx, now, retained, offer)
	if err != nil || expires.IsZero() {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	expires = earlierRelayDeadline(expires, time.UnixMilli(offer.Terms.challengeExpires))
	return consentCollectionOfferReply(offer, retained, true), earlierRelayDeadline(rowEnds, expires), nil
}

func loadAlternateConsentCollectionForOffer(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	offer relayDirectConsentOffer,
) (relaySiblingCollection, error) {
	denied := relaySiblingCollection{}
	if offer.Terms.route.Scope != scope {
		return denied, errRelayDirectRouteDenied
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relaySiblingConsentCollectionTable)
	if err != nil || !present {
		return denied, errRelayDirectRouteDenied
	}
	row, err := decodeRelaySiblingCollection(tx.QueryRowContext(ctx, `SELECT `+relaySiblingCollectionColumns+`
		FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=?
		AND json_extract(body,'$.OfferDigest')=?
		AND (SELECT count(*) FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=?
			AND json_extract(body,'$.OfferDigest')=?)=1`,
		scope.RelayID, scope.GenerationID, offer.Digest, scope.RelayID, scope.GenerationID, offer.Digest))
	if err != nil || !row.Alternate || row.OfferDigest != offer.Digest || row.ExpiresAtMS != offer.Terms.route.ExpiresAtMS {
		return denied, errRelayDirectRouteDenied
	}
	key, err := alternateConsentOfferKey(row)
	first, target := offer.Terms.route.First, offer.Terms.route.Second
	if first != row.Retained {
		first, target = target, first
	}
	if err != nil || key != offer.Key || first != row.Retained || target.Device != row.Sibling || target.RosterHead != row.SiblingRoster {
		return denied, errRelayDirectRouteDenied
	}
	return row, nil
}

// The caller has already authenticated the retained device and checked the
// original anchor in this writer snapshot. Reset only the expired half
// sealed by this invitation, and let the caller replace the ticket atomically.
func (mailbox relayDeviceMailbox) clearExpiredAlternateConsentHalf(ctx context.Context, tx *sql.Tx, now time.Time,
	row relaySiblingCollection,
) error {
	scope := mailbox.gate.authority.scope
	offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, row.OfferDigest)
	if err != nil {
		return errRelayDirectRouteDenied
	}
	sealed, err := loadAlternateConsentCollectionForOffer(ctx, tx, scope, offer)
	if err != nil || !sameSiblingCollection(sealed, row) {
		return errRelayDirectRouteDenied
	}
	terms := offer.Terms
	policy := mailbox.directConsent.limits
	digest, err := terms.digest(policy.policy)
	if err != nil || digest != row.OfferDigest || terms.fence != 0 || terms.route.ExpectedRevisions != [2]int64{} ||
		terms.challengeExpires > now.UnixMilli() {
		return errRelayDirectRouteDenied
	}
	pair := terms.pair()
	record, err := loadRelayDirectConsent(ctx, tx, pair)
	if err != nil || record.fence != 0 || record.revocation != "" || (record.confirmations != 1 && record.confirmations != 2) ||
		record.digest != digest || record.challenge != terms.challenge || record.challengeEnds != terms.challengeExpires {
		return errRelayDirectRouteDenied
	}
	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil || permissions != [2]relayDirectRoutePermission{} {
		return errRelayDirectRouteDenied
	}
	return saveRelayDirectConsent(ctx, tx, pair, relayDirectConsentRecord{}, true, policy.maxPairs)
}
