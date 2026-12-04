package main

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The installed consent policy uses this authorizer for message and attachment
// operations. The grant, installed permissions and the consent must all come
// from the same authority transaction.
func authorizeConsentManagedRelayDirectRoute(policy string) authorizeRelayDirectRoute {
	return authorizeConsentManagedRelayDirectRouteForStore(policy, nil)
}

func authorizeConsentManagedRelayDirectRouteForStore(policy string, store *membershipStore) authorizeRelayDirectRoute {
	return func(ctx context.Context, query membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		address relaypolicy.DeviceEnvelopeAddress, now time.Time) (relayDirectRouteWindow, error) {
		var denied relayDirectRouteWindow
		tx, ok := query.(*sql.Tx)
		if !ok || tx == nil || !validRelayDirectPair(address) {
			return denied, errRelayDirectRouteDenied
		}
		first := relayDirectRoutePairDevice{address.SenderID, address.SenderDeviceID}
		second := relayDirectRoutePairDevice{address.RecipientID, address.RecipientDeviceID}
		direction := 0
		if first.ProfileID > second.ProfileID {
			first, second = second, first
			direction = 1
		}
		pair := relayDirectConsentPair{scope, first, second}
		if !pair.valid() {
			return denied, errRelayDirectRouteDenied
		}
		record, err := loadRelayDirectConsent(ctx, tx, pair)
		if err != nil || record.confirmations != 3 {
			return denied, errRelayDirectRouteDenied
		}
		offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, record.digest)
		if err != nil || offer.Terms.pair() != pair {
			return denied, errRelayDirectRouteDenied
		}
		terms := offer.Terms
		digest, err := terms.digest(policy)
		if err != nil || digest != record.digest || record.fence != terms.fence ||
			record.challenge != terms.challenge || record.challengeEnds != terms.challengeExpires {
			return denied, errRelayDirectRouteDenied
		}

		route := terms.route
		permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(first, second))
		if err != nil {
			return denied, errRelayDirectRouteDenied
		}
		participants := [2]relayDirectRoutePairParticipant{route.First, route.Second}
		expiresAt := time.UnixMilli(route.ExpiresAtMS)
		expiresAt, err = temporarySiblingRouteDeadline(ctx, tx, store, scope, offer, participants, now, expiresAt)
		if err != nil {
			return denied, err
		}
		for i, participant := range participants {
			permission := permissions[i]
			if permission.Revoked || permission.Revision != route.ExpectedRevisions[i]+1 ||
				permission.ExpiresAtMS != route.ExpiresAtMS || permission.SenderGrantID != participant.GrantID ||
				permission.RecipientGrantID != participants[1-i].GrantID {
				return denied, errRelayDirectRouteDenied
			}
			roster, err := loadRelayRoster(ctx, tx, scope, participant.Device.ProfileID)
			if err != nil || roster.quarantined || roster.head != participant.RosterHead ||
				roster.proof.Record.ExpiresMS <= now.UnixMilli() {
				return denied, errRelayDirectRouteDenied
			}
			expiresAt = earlierRelayDeadline(expiresAt, time.UnixMilli(roster.proof.Record.ExpiresMS))
		}
		selected := permissions[direction]
		grantDeadline, err := directPermissionDeadline(ctx, tx, now, selected)
		if err != nil {
			return denied, errRelayDirectRouteDenied
		}
		return relayDirectRouteWindow{
			SenderGrantID: selected.SenderGrantID, RecipientGrantID: selected.RecipientGrantID,
			ExpiresAt: earlierRelayDeadline(expiresAt, grantDeadline), Revision: selected.Revision,
			RequireRevision: strings.HasPrefix(offer.Key.RequestID, relayDirectReactivationOfferPrefix),
		}, nil
	}
}
