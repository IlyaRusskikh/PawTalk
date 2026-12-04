package main

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Checking a prior approval does not create an offer, reserve a prekey or
// enable a route. The short response is meaningful only in this device session.
func (mailbox relayDeviceMailbox) temporarySiblingReactivationEligibilityHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.consentPreKeyHTTPEnabled() || mailbox.temporarySiblingStore() == nil || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	return mailbox.directConsentRefreshReadHTTP(ctx, controller, binding, credential, reply,
		func(ctx context.Context, tx *sql.Tx, publisher relayDirectConsentPublisher, now time.Time, actor relayDirectRoutePairParticipant) (any, time.Time, error) {
			deadline, err := mailbox.temporarySiblingReactivationDeadline(ctx, tx, now, actor, request.digest, publisher.limits.policy)
			if err != nil {
				return nil, time.Time{}, err
			}
			return struct {
				Eligible bool `json:"eligible"`
			}{true}, deadline, nil
		})
}

// An expired lease may still prove the prior scope. Both original endpoint
// enrollments and their current signed rosters remain independent requirements.
func (mailbox relayDeviceMailbox) temporarySiblingReactivationDeadline(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, predecessorDigest, policy string,
) (time.Time, error) {
	store := mailbox.temporarySiblingStore()
	if store == nil {
		return time.Time{}, errRelayDirectRouteDenied
	}
	scope := mailbox.gate.authority.scope
	predecessor, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, predecessorDigest)
	if err != nil || !strings.HasPrefix(predecessor.Key.RequestID, relayDirectSiblingOfferPrefix) {
		return time.Time{}, errRelayDirectRouteDenied
	}
	terms := predecessor.Terms
	digest, err := terms.digest(policy)
	route := terms.route
	if err != nil || digest != predecessorDigest || (actor != route.First && actor != route.Second) {
		return time.Time{}, errRelayDirectRouteDenied
	}
	pair := terms.pair()
	prior, err := loadRelayDirectConsent(ctx, tx, pair)
	if err != nil || prior.confirmations != 3 || prior.fence != terms.fence || prior.revocation != "" ||
		prior.digest != digest || prior.challenge != terms.challenge || prior.challengeEnds != terms.challengeExpires {
		return time.Time{}, errRelayDirectRouteDenied
	}
	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil {
		return time.Time{}, errRelayDirectRouteDenied
	}
	for i, sender := range [2]relayDirectRoutePairParticipant{route.First, route.Second} {
		permission := permissions[i]
		peer := permissions[1-i]
		if permission.Revoked || permission.Revision != route.ExpectedRevisions[i]+1 || permission.Revision >= relayHostSafeInteger ||
			permission.ExpiresAtMS != route.ExpiresAtMS || permission.SenderGrantID != sender.GrantID ||
			permission.RecipientGrantID != peer.SenderGrantID {
			return time.Time{}, errRelayDirectRouteDenied
		}
	}
	collection, sibling, err := readTemporarySiblingCollection(ctx, tx, scope, predecessor)
	if err != nil {
		return time.Time{}, err
	}
	retained := collection.Retained
	sender, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, retained, now)
	if err != nil || sender.Revision != collection.TemporaryWitnesses[0] {
		return time.Time{}, errRelayDirectRouteDenied
	}
	receiver, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, sibling, now)
	if err != nil || receiver.Revision != collection.TemporaryWitnesses[2] || receiver.CommunityDeviceID == sender.CommunityDeviceID {
		return time.Time{}, errRelayDirectRouteDenied
	}
	attempt, err := temporarySiblingPreKeyAttempt(scope, retained.Device, sibling.Device, digest)
	if err != nil {
		return time.Time{}, err
	}
	allocation := consentSignalPreKeyAllocation(digest, attempt, retained, sibling)
	expired, err := relaypolicy.HasExpiredConsentSignalPreKeyAllocation(ctx, tx, scope, allocation, now.UnixMilli())
	if err != nil || !expired {
		return time.Time{}, errRelayDirectRouteDenied
	}
	return time.UnixMilli(min(sender.ExpiresMS, receiver.ExpiresMS)), nil
}
