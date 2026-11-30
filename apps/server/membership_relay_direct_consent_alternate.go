package main

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// An explicit alternate invitation uses the old pair only as evidence of a
// prior bilateral agreement. Both devices in the new pair still authorize
// their own current grants and separately confirm the new terms.
func (mailbox relayDeviceMailbox) verifyAlternateConsentAnchor(ctx context.Context, tx *sql.Tx, now time.Time,
	anchorDigest string, retained relayDirectRoutePairParticipant, targetDeviceID string,
) (relayDirectRoutePairParticipant, time.Time, error) {
	denied := relayDirectRoutePairParticipant{}
	scope := mailbox.gate.authority.scope
	anchor, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, anchorDigest)
	if err != nil || !validHexID(targetDeviceID, 64) {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	terms := anchor.Terms
	canonical, err := terms.digest(mailbox.directConsent.limits.policy)
	if err != nil || canonical != anchorDigest || terms.route.ExpiresAtMS <= now.UnixMilli() {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	participants := [2]relayDirectRoutePairParticipant{terms.route.First, terms.route.Second}
	localIndex := 0
	if participants[1].Device == retained.Device {
		localIndex = 1
	}
	local, oldPeer := participants[localIndex], participants[1-localIndex]
	if local.Device != retained.Device || local.GrantID != retained.GrantID || oldPeer.Device.DeviceID == targetDeviceID {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}

	pair := terms.pair()
	record, err := loadRelayDirectConsent(ctx, tx, pair)
	if err != nil || record.confirmations != 3 || record.digest != anchorDigest || record.fence != terms.fence ||
		record.challenge != terms.challenge || record.challengeEnds != terms.challengeExpires {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	if err := verifyRelayRetainedDevice(ctx, tx, scope, now, local.Device, local.RosterHead, retained.RosterHead); err != nil {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	localRoster, err := loadRelayRoster(ctx, tx, scope, local.Device.ProfileID)
	if err != nil {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	peerRoster, err := loadRelayRoster(ctx, tx, scope, oldPeer.Device.ProfileID)
	if err != nil || relayRosterDeviceKey(peerRoster.proof.Record, targetDeviceID) == "" {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	removed := relayRosterDeviceKey(peerRoster.proof.Record, oldPeer.Device.DeviceID) == ""
	if err := verifyRelayDeviceRosterHistory(ctx, tx, scope, now, oldPeer.Device, oldPeer.RosterHead, peerRoster.head, removed); err != nil {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}

	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	deadline := min(terms.route.ExpiresAtMS, localRoster.proof.Record.ExpiresMS, peerRoster.proof.Record.ExpiresMS)
	for i, participant := range participants {
		revision := terms.route.ExpectedRevisions[i] + 1
		if removed {
			revision++
		}
		permission := permissions[i]
		if permission.Revision != revision || permission.Revoked != removed || permission.ExpiresAtMS != terms.route.ExpiresAtMS ||
			permission.SenderGrantID != participant.GrantID || permission.RecipientGrantID != participants[1-i].GrantID {
			return denied, time.Time{}, errRelayDirectRouteDenied
		}
		expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), participant.Device.ProfileID, participant.GrantID)
		if err != nil {
			return denied, time.Time{}, errRelayDirectRouteDenied
		}
		deadline = min(deadline, expiry)
	}
	if deadline <= now.UnixMilli() {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	oldPeer.RosterHead = peerRoster.head
	return oldPeer, time.UnixMilli(deadline), nil
}

func (mailbox relayDeviceMailbox) verifyAlternateConsentConfirmation(ctx context.Context, tx *sql.Tx,
	now time.Time, offer relayDirectConsentOffer,
) error {
	scope := mailbox.gate.authority.scope
	if !strings.HasPrefix(offer.Key.RequestID, relayDirectAlternateOfferPrefix) {
		return errRelayDirectRouteDenied
	}
	row, err := loadAlternateConsentCollectionForOffer(ctx, tx, scope, offer)
	if err != nil || row.ExpiresAtMS <= now.UnixMilli() {
		return errRelayDirectRouteDenied
	}
	opposite, expires, err := mailbox.verifyAlternateConsentAnchor(ctx, tx, now, row.AnchorDigest, row.Retained, row.Sibling.DeviceID)
	if err != nil || opposite.Device.ProfileID != row.Sibling.ProfileID || opposite.RosterHead != row.SiblingRoster ||
		expires.UnixMilli() < offer.Terms.route.ExpiresAtMS {
		return errRelayDirectRouteDenied
	}
	return nil
}

func (mailbox relayDeviceMailbox) confirmAlternateConsentHTTP(ctx context.Context, request relayMailboxHTTPRequest,
	binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.siblingConsentHTTPEnabled() || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	var terms relayDirectConsentTerms
	authenticate := func(ctx context.Context, tx *sql.Tx) (relayDirectRoutePairParticipant, error) {
		actor, _, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return relayDirectRoutePairParticipant{}, errRelayDirectRouteDenied
		}
		offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, gate.authority.scope, request.digest)
		if err != nil || (actor != offer.Terms.route.First && actor != offer.Terms.route.Second) ||
			mailbox.verifyAlternateConsentConfirmation(ctx, tx, gate.clock(), offer) != nil {
			return relayDirectRoutePairParticipant{}, errRelayDirectRouteDenied
		}
		canonical, err := offer.Terms.digest(publisher.limits.policy)
		if err != nil || canonical != request.digest || (terms != (relayDirectConsentTerms{}) && terms != offer.Terms) {
			return relayDirectRoutePairParticipant{}, errRelayDirectRouteDenied
		}
		terms = offer.Terms
		return actor, nil
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := authenticate(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	// The callback runs again in the planning and protected commit
	// transactions. A concurrent anchor revocation fences the second half.
	committed, err := publisher.confirmAuthenticated(ctx, terms, authenticate)
	if err != nil {
		return err
	}
	return reply(map[string]bool{"committed": committed})
}
