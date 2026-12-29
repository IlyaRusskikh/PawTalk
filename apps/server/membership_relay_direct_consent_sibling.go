package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// prepareSiblingConsentOffer is an internal writer primitive. The authentication
// callbacks prove both exact devices in the same Relay snapshot. Each device
// must still confirm the resulting terms independently. The active anchor
// only establishes eligibility within the same grant/roster/Relay context.
func (mailbox relayDeviceMailbox) prepareSiblingConsentOffer(ctx context.Context, anchorDigest, attempt, replacesDigest string,
	window relayDirectConsentIssueWindow, authenticateRetained, authenticateSibling relayDirectConsentActor,
) (relayDirectConsentOffer, error) {
	if !mailbox.directConsentIssueHTTPEnabled() || mailbox.temporarySiblingStore() != nil ||
		!validHexID(anchorDigest, 64) || !validHexID(attempt, 64) ||
		(replacesDigest != "" && !validHexID(replacesDigest, 64)) ||
		authenticateRetained == nil || authenticateSibling == nil {
		return relayDirectConsentOffer{}, errRelayDirectRouteDenied
	}
	gate, policy := mailbox.gate, mailbox.directConsent
	publisher := relayDirectConsentPublisher{gate: gate, limits: policy.limits}
	operation, err := randomHex(32)
	if err != nil {
		return relayDirectConsentOffer{}, err
	}
	var issued relayDirectConsentOffer
	_, err = gate.change(ctx, operation, func(ctx context.Context, tx *sql.Tx) error {
		now := gate.clock()
		retained, err := authenticateRetained(ctx, tx)
		if err != nil {
			return errRelayDirectRouteDenied
		}
		sibling, err := authenticateSibling(ctx, tx)
		if err != nil {
			return errRelayDirectRouteDenied
		}
		opposite, anchorExpires, err := mailbox.verifySiblingConsentAnchor(ctx, tx, now, anchorDigest, retained, sibling.Device.DeviceID)
		if err != nil || sibling.Device.ProfileID != opposite.Device.ProfileID || sibling.RosterHead != opposite.RosterHead {
			return errRelayDirectRouteDenied
		}
		returned, err := mailbox.storeFirstSiblingConsent(ctx, tx, now, publisher, attempt, anchorDigest, replacesDigest,
			anchorExpires, retained, sibling, window)
		if err == nil || errors.Is(err, errRelayDirectConsentUnchanged) {
			issued = returned
		}
		return err
	})
	if errors.Is(err, errRelayDirectConsentUnchanged) {
		err = nil
	}
	if err != nil {
		return relayDirectConsentOffer{}, err
	}
	return issued, nil
}

func (mailbox relayDeviceMailbox) verifySiblingConsentAnchor(ctx context.Context, tx *sql.Tx, now time.Time,
	anchorDigest string, retained relayDirectRoutePairParticipant, siblingID string,
) (relayDirectRoutePairParticipant, time.Time, error) {
	denied := relayDirectRoutePairParticipant{}
	scope := mailbox.gate.authority.scope
	anchor, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, anchorDigest)
	requestID := anchor.Key.RequestID
	candidate := strings.HasPrefix(requestID, relayCandidateConsentOfferPrefix) &&
		validHexID(strings.TrimPrefix(requestID, relayCandidateConsentOfferPrefix), 64) && mailbox.candidateConsentEnabled()
	if err != nil || (!validHexID(requestID, 64) && !candidate) {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	first, opposite := anchor.Terms.route.First, anchor.Terms.route.Second
	if retained == opposite {
		first, opposite = opposite, first
	}
	if retained != first || siblingID == opposite.Device.DeviceID {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	canonical, err := anchor.Terms.digest(mailbox.directConsent.limits.policy)
	if err != nil || canonical != anchorDigest {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	status, err := mailbox.readDirectConsentStatus(ctx, tx, now, anchor.Terms, anchorDigest, retained)
	if err != nil || !status.Active {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	roster, err := loadRelayRoster(ctx, tx, scope, opposite.Device.ProfileID)
	if err != nil || roster.quarantined || roster.head != opposite.RosterHead {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	for _, device := range roster.proof.Record.Devices {
		if device.DeviceID == siblingID {
			return opposite, time.UnixMilli(status.ExpiresAtMS), nil
		}
	}
	return denied, time.Time{}, errRelayDirectRouteDenied
}

func (mailbox relayDeviceMailbox) storeFirstSiblingConsent(ctx context.Context, tx *sql.Tx, now time.Time,
	publisher relayDirectConsentPublisher, attempt, anchorDigest, replacesDigest string, anchorExpires time.Time,
	retained, sibling relayDirectRoutePairParticipant, window relayDirectConsentIssueWindow,
) (relayDirectConsentOffer, error) {
	reject := relayDirectConsentOffer{}
	scope := publisher.gate.authority.scope
	key, err := relaySiblingOfferKey(anchorDigest, attempt, replacesDigest, retained.Device, sibling.Device)
	if err != nil {
		return reject, err
	}
	first, second := retained, sibling
	if first.Device.ProfileID > second.Device.ProfileID {
		first, second = second, first
	}
	pair := relayDirectConsentPair{scope, first.Device, second.Device}
	if !pair.valid() || !validHexID(window.challenge, 64) {
		return reject, errRelayDirectRouteDenied
	}
	previous, err := loadRelayStoredConsentOffer(ctx, tx, scope, key)
	if err == nil {
		route := previous.Terms.route
		if first != route.First || second != route.Second {
			return reject, errRelayDirectRouteDenied
		}
		deadline, err := mailbox.reusableConsentOffer(ctx, tx, now, retained, previous)
		if err != nil || deadline.IsZero() {
			return reject, errRelayDirectRouteDenied
		}
		return previous, errRelayDirectConsentUnchanged
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return reject, err
	}
	record, err := readOptionalRelayDirectConsent(ctx, tx, pair)
	if err != nil || (record == (relayDirectConsentRecord{})) != (replacesDigest == "") {
		return reject, errRelayDirectRouteDenied
	}
	// The sibling may use its own grant. That exact grant is checked against
	// the sibling's profile here and again for both confirmations.
	grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), sibling.Device.ProfileID, sibling.GrantID)
	if err != nil {
		return reject, errRelayDirectRouteDenied
	}
	policyEnds := earlierRelayDeadline(window.policyEnds, anchorExpires)
	expires := earlierRelayDeadline(window.leaseEnds, earlierRelayDeadline(policyEnds, time.UnixMilli(grantExpiry)))
	terms := relayDirectConsentTerms{
		route: relayVerifiedDirectRoutePairConsent{Scope: scope, First: first, Second: second,
			ExpiresAtMS: expires.UnixMilli(), PolicyExpiresAtMS: policyEnds.UnixMilli()},
		challenge:        window.challenge,
		challengeExpires: earlierRelayDeadline(window.challengeEnds, expires.Add(-time.Millisecond)).UnixMilli(),
	}
	// A zero fence and revisions must still match the live pair. Never
	// repair or recreate a previously revoked route from the anchor.
	if err := publisher.verifyTerms(ctx, tx, now, pair, terms); err != nil {
		return reject, err
	}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		return reject, err
	}
	if replacesDigest != "" {
		if err := publisher.retireExpiredSiblingHalf(ctx, tx, now, terms, replacesDigest, record); err != nil {
			return reject, err
		}
	}
	changed, err := storeRelayDirectConsentOffer(ctx, tx, key, terms, digest, mailbox.directConsent.maxOffers, now)
	if err != nil {
		return reject, err
	}
	if !changed {
		return reject, errRelayDirectRouteDenied
	}
	return relayDirectConsentOffer{Key: key, Terms: terms, Digest: digest}, nil
}

func relaySiblingOfferKey(anchorDigest, attempt, replacesDigest string, retained, sibling relayDirectRoutePairDevice) (relaypolicy.FriendRequestInboxKey, error) {
	digest, err := relayDirectConsentDigest("pawtalk-relay-sibling-offer-key-v1", anchorDigest, attempt, replacesDigest,
		retained.ProfileID, retained.DeviceID, sibling.ProfileID, sibling.DeviceID)
	if err != nil {
		return relaypolicy.FriendRequestInboxKey{}, err
	}
	return relaypolicy.FriendRequestInboxKey{RequesterID: retained.ProfileID, RequestID: relayDirectSiblingOfferPrefix + digest}, nil
}

// Retire the exact expired attempt and its single half in the same writer
// transaction that stores fresh terms. The old digest no longer resolves.
func (publisher relayDirectConsentPublisher) retireExpiredSiblingHalf(ctx context.Context, tx *sql.Tx,
	now time.Time, next relayDirectConsentTerms, replacesDigest string, record relayDirectConsentRecord,
) error {
	if record.fence != 0 || record.revocation != "" || (record.confirmations != 1 && record.confirmations != 2) ||
		record.digest != replacesDigest || record.challengeEnds > now.UnixMilli() || record.challenge == next.challenge {
		return errRelayDirectRouteDenied
	}
	pair := next.pair()
	old, err := loadRelayDirectConsentOfferByDigest(ctx, tx, pair.scope, replacesDigest)
	if err != nil || !strings.HasPrefix(old.Key.RequestID, relayDirectSiblingOfferPrefix) ||
		old.Terms.route.First != next.route.First || old.Terms.route.Second != next.route.Second ||
		old.Terms.route.ExpectedRevisions != [2]int64{} || old.Terms.fence != 0 ||
		old.Terms.challenge != record.challenge || old.Terms.challengeExpires != record.challengeEnds {
		return errRelayDirectRouteDenied
	}
	canonical, err := old.Terms.digest(publisher.limits.policy)
	if err != nil || canonical != replacesDigest {
		return errRelayDirectRouteDenied
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM main.relay_direct_consent_offers
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND terms_digest=?`,
		pair.scope.RelayID, pair.scope.GenerationID, old.Key.RequesterID, old.Key.RequestID, replacesDigest)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return errors.Join(errRelayDirectRouteDenied, err)
	}
	return saveRelayDirectConsent(ctx, tx, pair, relayDirectConsentRecord{}, true, publisher.limits.maxPairs)
}
