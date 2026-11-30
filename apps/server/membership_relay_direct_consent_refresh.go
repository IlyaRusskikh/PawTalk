package main

import (
	"context"
	"database/sql"
	"time"
)

// prepareSamePairConsentRefresh runs on the authority snapshot with a current
// authenticated device. The old offer proves the previous context only. This
// step grants no delivery access and does not alter either consent.
func (publisher relayDirectConsentPublisher) prepareSamePairConsentRefresh(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, anchorDigest string, window relayDirectConsentIssueWindow,
) (relayDirectConsentTerms, error) {
	denied := relayDirectConsentTerms{}
	if publisher.gate == nil || tx == nil || !publisher.limits.valid(publisher.gate.authority.maxRows) {
		return denied, errRelayDirectRouteDenied
	}
	scope := publisher.gate.authority.scope
	anchor, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, anchorDigest)
	if err != nil {
		return denied, errRelayDirectRouteDenied
	}
	old := anchor.Terms
	digest, err := old.digest(publisher.limits.policy)
	if err != nil || digest != anchorDigest || window.challenge == old.challenge ||
		!validHexID(window.challenge, 64) || old.route.ExpiresAtMS <= now.UnixMilli() {
		return denied, errRelayDirectRouteDenied
	}

	pair := old.pair()
	record, err := loadRelayDirectConsent(ctx, tx, pair)
	if err != nil || record.confirmations != 3 || record.fence != old.fence ||
		record.digest != digest || record.challenge != old.challenge || record.challengeEnds != old.challengeExpires {
		return denied, errRelayDirectRouteDenied
	}
	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil {
		return denied, errRelayDirectRouteDenied
	}

	next := old
	next.challenge = window.challenge
	window.leaseEnds = earlierRelayDeadline(window.leaseEnds, time.UnixMilli(old.route.ExpiresAtMS))
	window.policyEnds = earlierRelayDeadline(window.policyEnds, time.UnixMilli(old.route.PolicyExpiresAtMS))
	for i, participant := range [2]*relayDirectRoutePairParticipant{&next.route.First, &next.route.Second} {
		permission := permissions[i]
		peer := permissions[1-i]
		if permission.Revision != old.route.ExpectedRevisions[i]+1 || permission.ExpiresAtMS != old.route.ExpiresAtMS ||
			permission.SenderGrantID != participant.GrantID || permission.RecipientGrantID != peer.SenderGrantID {
			return denied, errRelayDirectRouteDenied
		}
		grantDeadline, err := directPermissionDeadline(ctx, tx, now, permission)
		if err != nil {
			return denied, errRelayDirectRouteDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, participant.Device.ProfileID)
		if err != nil {
			return denied, errRelayDirectRouteDenied
		}
		if err := verifyRelayRetainedDevice(ctx, tx, scope, now, participant.Device, participant.RosterHead, roster.head); err != nil {
			return denied, errRelayDirectRouteDenied
		}
		participant.RosterHead = roster.head
		next.route.ExpectedRevisions[i] = permission.Revision
		window.leaseEnds = earlierRelayDeadline(window.leaseEnds, grantDeadline)
		window.leaseEnds = earlierRelayDeadline(window.leaseEnds, time.UnixMilli(roster.proof.Record.ExpiresMS))
	}
	if (actor != next.route.First && actor != next.route.Second) ||
		(next.route.First.RosterHead == old.route.First.RosterHead && next.route.Second.RosterHead == old.route.Second.RosterHead) {
		return denied, errRelayDirectRouteDenied
	}
	next.route.PolicyExpiresAtMS = window.policyEnds.UnixMilli()
	next.route.ExpiresAtMS = earlierRelayDeadline(window.leaseEnds, window.policyEnds).UnixMilli()
	next.challengeExpires = earlierRelayDeadline(window.challengeEnds, time.UnixMilli(next.route.ExpiresAtMS-1)).UnixMilli()
	if err := publisher.verifyTerms(ctx, tx, now, pair, next); err != nil {
		return denied, err
	}
	return next, nil
}
