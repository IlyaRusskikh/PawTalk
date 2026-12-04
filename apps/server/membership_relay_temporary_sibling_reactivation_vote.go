package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func temporarySiblingReactivationIndex(predecessor string) (string, error) {
	return relayDirectConsentDigest("pawtalk-temporary-sibling-reactivation-index-v1", predecessor)
}

func temporarySiblingReactivationVoteFrame(predecessor, digest string, scope relaypolicy.FriendCodeScope,
	device relayDirectRoutePairDevice,
) ([]byte, error) {
	return signatureFrame("pawtalk-temporary-sibling-reactivation-vote-v1", scope.RelayID, scope.GenerationID,
		predecessor, digest, device.ProfileID, device.DeviceID)
}

func (mailbox relayDeviceMailbox) readTemporarySiblingReactivationOffer(ctx context.Context, tx *sql.Tx,
	predecessor, index string,
) (relayDirectConsentOffer, relayDirectConsentRefreshRecord, error) {
	scope := mailbox.gate.authority.scope
	record, err := loadRelayDirectConsentRefresh(ctx, tx, scope, index)
	if err != nil {
		return relayDirectConsentOffer{}, record, err
	}
	offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, record.digest)
	if err != nil || offer.Key.RequestID != relayDirectReactivationOfferPrefix+predecessor ||
		offer.Key.RequesterID != offer.Terms.route.First.Device.ProfileID {
		return relayDirectConsentOffer{}, record, errRelayDirectRouteDenied
	}
	digest, err := offer.Terms.digest(mailbox.directConsent.limits.policy)
	if err != nil || digest != record.digest || digest == predecessor {
		return relayDirectConsentOffer{}, record, errRelayDirectRouteDenied
	}
	return offer, record, nil
}

func (mailbox relayDeviceMailbox) issueTemporarySiblingReactivation(ctx context.Context, tx *sql.Tx, now, issuedAt time.Time,
	actor relayDirectRoutePairParticipant, predecessor, nonce string,
) (relayDirectConsentOffer, error) {
	var denied relayDirectConsentOffer
	policy := mailbox.directConsent
	scope := mailbox.gate.authority.scope
	index, err := temporarySiblingReactivationIndex(predecessor)
	if err != nil {
		return denied, err
	}
	prior, record, err := mailbox.readTemporarySiblingReactivationOffer(ctx, tx, predecessor, index)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return denied, err
	}
	replacing := err == nil
	if replacing && record.confirmations == 3 {
		status, err := mailbox.readDirectConsentStatus(ctx, tx, now, prior.Terms, prior.Digest, actor)
		if err != nil || !status.Active {
			return denied, errRelayDirectRouteDenied
		}
		return prior, errRelayDirectConsentUnchanged
	}
	source, err := mailbox.readTemporarySiblingReactivationSource(ctx, tx, now, actor, predecessor, policy.limits.policy)
	if err != nil {
		return denied, err
	}
	if replacing && prior.Terms.challengeExpires > now.UnixMilli() {
		if !matchesTemporarySiblingSuccessor(source, prior.Terms) {
			return denied, errRelayDirectRouteDenied
		}
		return prior, errRelayDirectConsentUnchanged
	}
	if mailbox.gate.pausedIngress != nil {
		return denied, errRelayIngressPaused
	}
	terms := source.terms
	terms.challenge, err = relayDirectConsentDigest("pawtalk-temporary-sibling-reactivation-challenge-v1", predecessor, nonce)
	if err != nil || !validHexID(nonce, 64) || terms.challenge == prior.Terms.challenge {
		return denied, errRelayDirectRouteDenied
	}
	terms.route.ExpectedRevisions[0]++
	terms.route.ExpectedRevisions[1]++
	// PREPARE and COMMIT run this mutation separately. Derive stored terms
	// from the one request instant, and check their validity against live time.
	if now.Before(issuedAt) {
		return denied, errRelayDirectRouteDenied
	}
	terms.challengeExpires = issuedAt.Add(policy.limits.challengeTTL).UnixMilli()
	terms.route.ExpiresAtMS = earlierRelayDeadline(source.deadline, issuedAt.Add(policy.limits.maxLease)).UnixMilli()
	terms.route.PolicyExpiresAtMS = terms.route.ExpiresAtMS
	publisher := relayDirectConsentPublisher{gate: mailbox.gate, limits: policy.limits}
	if err := publisher.verifyTerms(ctx, tx, now, terms.pair(), terms); err != nil {
		return denied, err
	}
	digest, err := terms.digest(policy.limits.policy)
	key := relaypolicy.FriendRequestInboxKey{RequesterID: terms.route.First.Device.ProfileID,
		RequestID: relayDirectReactivationOfferPrefix + predecessor}
	offer := relayDirectConsentOffer{Key: key, Terms: terms, Digest: digest}
	if err != nil || !offer.valid() || digest == predecessor {
		return denied, errRelayDirectRouteDenied
	}
	if replacing {
		result, err := tx.ExecContext(ctx, `DELETE FROM main.relay_direct_consent_offers WHERE relay_id=? AND generation_id=?
			AND requester_id=? AND request_id=? AND terms_digest=?`, scope.RelayID, scope.GenerationID, key.RequesterID, key.RequestID, prior.Digest)
		if err := relaySiblingCollectionWrite(result, err); err != nil {
			return denied, err
		}
	}
	result, err := insertRelayDirectConsentOffer(ctx, tx, offer, policy.maxOffers)
	if err := relaySiblingCollectionWrite(result, err); err != nil {
		return denied, err
	}
	if err := saveRelayDirectConsentRefresh(ctx, tx, scope, relayDirectConsentRefreshRecord{anchorDigest: index, digest: digest},
		policy.maxOffers); err != nil {
		return denied, err
	}
	return offer, nil
}

func matchesTemporarySiblingSuccessor(source temporarySiblingReactivationSource, terms relayDirectConsentTerms) bool {
	old, next := source.terms.route, terms.route
	return old.First == next.First && old.Second == next.Second && old.Scope == next.Scope &&
		source.terms.fence == terms.fence && next.ExpectedRevisions == [2]int64{old.ExpectedRevisions[0] + 1, old.ExpectedRevisions[1] + 1} &&
		next.ExpiresAtMS <= source.deadline.UnixMilli()
}

func (mailbox relayDeviceMailbox) confirmTemporarySiblingReactivation(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, predecessor, digest, signedVote string,
) (bool, error) {
	scope := mailbox.gate.authority.scope
	index, err := temporarySiblingReactivationIndex(predecessor)
	if err != nil {
		return false, err
	}
	offer, record, err := mailbox.readTemporarySiblingReactivationOffer(ctx, tx, predecessor, index)
	terms := offer.Terms
	if err != nil || offer.Digest != digest || (actor != terms.route.First && actor != terms.route.Second) {
		return false, errRelayDirectRouteDenied
	}
	roster, err := loadRelayRoster(ctx, tx, scope, actor.Device.ProfileID)
	if err != nil || roster.quarantined || roster.head != actor.RosterHead || roster.proof.Record.ExpiresMS <= now.UnixMilli() {
		return false, errRelayDirectRouteDenied
	}
	frame, frameErr := temporarySiblingReactivationVoteFrame(predecessor, digest, scope, actor.Device)
	key, keyErr := decodeFixed(relayRosterDeviceKey(roster.proof.Record, actor.Device.DeviceID), ed25519.PublicKeySize)
	signature, signatureErr := decodeFixed(signedVote, ed25519.SignatureSize)
	if frameErr != nil || keyErr != nil || signatureErr != nil || !ed25519.Verify(key, frame, signature) {
		return false, errRelayDirectRouteDenied
	}
	if record.confirmations == 3 {
		status, err := mailbox.readDirectConsentStatus(ctx, tx, now, terms, digest, actor)
		if err != nil || !status.Active {
			return false, errRelayDirectRouteDenied
		}
		return true, errRelayDirectConsentUnchanged
	}
	source, err := mailbox.readTemporarySiblingReactivationSource(ctx, tx, now, actor, predecessor, mailbox.directConsent.limits.policy)
	if err != nil || terms.challengeExpires <= now.UnixMilli() || !matchesTemporarySiblingSuccessor(source, terms) {
		return false, errRelayDirectRouteDenied
	}
	mask := 1
	if actor == terms.route.Second {
		mask = 2
	}
	if record.confirmations&mask != 0 {
		return false, errRelayDirectConsentUnchanged
	}
	if mailbox.gate.pausedIngress != nil {
		return false, errRelayIngressPaused
	}
	record.confirmations |= mask
	if record.confirmations == 3 {
		changed, err := storeRelayDirectRoutePair(ctx, tx, scope, now, terms.route)
		if err != nil || !changed {
			return false, errors.Join(errRelayDirectRouteDenied, err)
		}
		live := relayDirectConsentRecord{fence: terms.fence, digest: digest, challenge: terms.challenge,
			challengeEnds: terms.challengeExpires, confirmations: 3}
		if err := saveRelayDirectConsent(ctx, tx, terms.pair(), live, true, mailbox.directConsent.limits.maxPairs); err != nil {
			return false, err
		}
		collection := source.collection
		collection.ReplacesDigest = predecessor
		if err := settleRelaySiblingCollection(ctx, tx, scope, collection, offer); err != nil {
			return false, err
		}
	}
	if err := saveRelayDirectConsentRefresh(ctx, tx, scope, record, mailbox.directConsent.maxOffers); err != nil {
		return false, err
	}
	return record.confirmations == 3, nil
}
