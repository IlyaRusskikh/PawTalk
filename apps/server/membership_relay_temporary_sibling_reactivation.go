package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func (mailbox relayDeviceMailbox) temporarySiblingReactivationHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.consentPreKeyHTTPEnabled() || mailbox.temporarySiblingStore() == nil || !validHexID(request.digest, 64) {
		return errRelayDirectRouteDenied
	}
	issue := request.op == "issueTemporarySiblingReactivation"
	if !issue && (request.op != "confirmTemporarySiblingReactivation" || !validHexID(request.anchorDigest, 64) ||
		request.digest == request.anchorDigest) {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	nonce, err := randomHex(32)
	if err != nil {
		return err
	}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	issuedAt := gate.clock()
	var result any
	var checkedAt, deadline time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		actor, expiresAtMS, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil {
			return err
		}
		checkedAt, deadline = gate.clock(), time.UnixMilli(expiresAtMS)
		if !deadline.After(checkedAt) {
			return errRelayDirectRouteDenied
		}
		if !issue {
			committed, err := mailbox.confirmTemporarySiblingReactivation(ctx, tx, checkedAt, actor, request.anchorDigest,
				request.digest, request.signature)
			result = map[string]bool{"committed": committed}
			return err
		}
		offer, err := mailbox.issueTemporarySiblingReactivation(ctx, tx, checkedAt, issuedAt, actor, request.digest, nonce)
		if err != nil && !errors.Is(err, errRelayDirectConsentUnchanged) {
			return err
		}
		offerDeadline := time.UnixMilli(offer.Terms.challengeExpires)
		if !offerDeadline.After(checkedAt) {
			offerDeadline = time.UnixMilli(offer.Terms.route.ExpiresAtMS)
		}
		deadline = earlierRelayDeadline(deadline, offerDeadline)
		local, peer := offer.Terms.route.First, offer.Terms.route.Second
		if actor == peer {
			local, peer = peer, local
		}
		if actor != local {
			return errRelayDirectRouteDenied
		}
		result = relayDirectConsentRefreshIssueReply{relayDirectConsentIssueReply: directConsentOfferReply(offer.Terms, offer.Digest, actor),
			LocalRosterHead: local.RosterHead, PeerRosterHead: peer.RosterHead}
		return err
	})
	if err != nil && (!errors.Is(err, errRelayDirectConsentUnchanged) || gate.runtime.authorityUncertain) {
		return err
	}
	now := gate.clock()
	if result == nil || now.Before(checkedAt) || !now.Before(deadline) {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(now))
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
}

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
			source, err := mailbox.readTemporarySiblingReactivationSource(ctx, tx, now, actor, request.digest, publisher.limits.policy)
			if err != nil {
				return nil, time.Time{}, err
			}
			return struct {
				Eligible bool `json:"eligible"`
			}{true}, source.deadline, nil
		})
}

type temporarySiblingReactivationSource struct {
	terms      relayDirectConsentTerms
	collection relaySiblingCollection
	deadline   time.Time
}

// An expired lease may still prove the prior scope. Both original endpoint
// enrollments and their current signed rosters remain independent requirements.
func (mailbox relayDeviceMailbox) readTemporarySiblingReactivationSource(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, predecessorDigest, policy string,
) (temporarySiblingReactivationSource, error) {
	var denied temporarySiblingReactivationSource
	store := mailbox.temporarySiblingStore()
	if store == nil {
		return denied, errRelayDirectRouteDenied
	}
	scope := mailbox.gate.authority.scope
	predecessor, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, predecessorDigest)
	if err != nil || !(strings.HasPrefix(predecessor.Key.RequestID, relayDirectSiblingOfferPrefix) ||
		strings.HasPrefix(predecessor.Key.RequestID, relayDirectReactivationOfferPrefix)) {
		return denied, errRelayDirectRouteDenied
	}
	terms := predecessor.Terms
	digest, err := terms.digest(policy)
	route := terms.route
	if err != nil || digest != predecessorDigest || (actor != route.First && actor != route.Second) {
		return denied, errRelayDirectRouteDenied
	}
	pair := terms.pair()
	prior, err := loadRelayDirectConsent(ctx, tx, pair)
	if err != nil || prior.confirmations != 3 || prior.fence != terms.fence || prior.revocation != "" ||
		prior.digest != digest || prior.challenge != terms.challenge || prior.challengeEnds != terms.challengeExpires {
		return denied, errRelayDirectRouteDenied
	}
	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil {
		return denied, errRelayDirectRouteDenied
	}
	for i, sender := range [2]relayDirectRoutePairParticipant{route.First, route.Second} {
		permission := permissions[i]
		peer := permissions[1-i]
		if permission.Revoked || permission.Revision != route.ExpectedRevisions[i]+1 || permission.Revision >= relayHostSafeInteger ||
			permission.ExpiresAtMS != route.ExpiresAtMS || permission.SenderGrantID != sender.GrantID ||
			permission.RecipientGrantID != peer.SenderGrantID {
			return denied, errRelayDirectRouteDenied
		}
	}
	collection, sibling, err := readTemporarySiblingCollection(ctx, tx, scope, predecessor)
	if err != nil {
		return denied, err
	}
	retained := collection.Retained
	deadline, err := currentTemporarySiblingWitnessDeadline(ctx, tx, store, scope, collection, sibling, now)
	if err != nil {
		return denied, err
	}
	attempt, err := temporarySiblingPreKeyAttempt(scope, retained.Device, sibling.Device, digest)
	if err != nil {
		return denied, err
	}
	allocation := consentSignalPreKeyAllocation(digest, attempt, retained, sibling)
	expired, err := relaypolicy.HasExpiredConsentSignalPreKeyAllocation(ctx, tx, scope, allocation, now.UnixMilli())
	if err != nil || !expired {
		return denied, errRelayDirectRouteDenied
	}
	return temporarySiblingReactivationSource{terms: terms, collection: collection, deadline: deadline}, nil
}

func currentTemporarySiblingWitnessDeadline(ctx context.Context, tx *sql.Tx, store *membershipStore, scope relaypolicy.FriendCodeScope,
	collection relaySiblingCollection, sibling relayDirectRoutePairParticipant, now time.Time,
) (time.Time, error) {
	if collection.TemporaryWitnesses == nil {
		return time.Time{}, errRelayDirectRouteDenied
	}
	sender, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, collection.Retained, now)
	if err != nil || sender.Revision != collection.TemporaryWitnesses[0] {
		return time.Time{}, errRelayDirectRouteDenied
	}
	receiver, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, sibling, now)
	if err != nil || receiver.Revision != collection.TemporaryWitnesses[2] || receiver.CommunityDeviceID == sender.CommunityDeviceID {
		return time.Time{}, errRelayDirectRouteDenied
	}
	return time.UnixMilli(min(sender.ExpiresMS, receiver.ExpiresMS)), nil
}
