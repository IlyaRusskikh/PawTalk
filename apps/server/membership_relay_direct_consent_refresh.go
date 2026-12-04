package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// prepareSamePairConsentRefresh runs on the authority snapshot with a current
// authenticated device. The old offer proves the previous context only. This
// step grants no delivery access and does not alter either consent.
func (publisher relayDirectConsentPublisher) prepareSamePairConsentRefresh(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, anchorDigest string, window relayDirectConsentIssueWindow,
) (relayDirectConsentTerms, error) {
	denied := relayDirectConsentTerms{}
	state, err := publisher.readSamePairConsentRefreshState(ctx, tx, now, actor, anchorDigest)
	if err != nil {
		return denied, err
	}
	old, route := state.old, state.route
	if window.challenge == old.challenge || !validHexID(window.challenge, 64) ||
		(route.First.RosterHead == old.route.First.RosterHead && route.Second.RosterHead == old.route.Second.RosterHead) {
		return denied, errRelayDirectRouteDenied
	}
	next := old
	next.route = route
	next.challenge = window.challenge
	window.policyEnds = earlierRelayDeadline(window.policyEnds, time.UnixMilli(old.route.PolicyExpiresAtMS))
	next.route.PolicyExpiresAtMS = window.policyEnds.UnixMilli()
	next.route.ExpiresAtMS = earlierRelayDeadline(earlierRelayDeadline(window.leaseEnds, state.deadline), window.policyEnds).UnixMilli()
	next.challengeExpires = earlierRelayDeadline(window.challengeEnds, time.UnixMilli(next.route.ExpiresAtMS-1)).UnixMilli()
	if err := publisher.verifyTerms(ctx, tx, now, old.pair(), next); err != nil {
		return denied, err
	}
	return next, nil
}

type relaySamePairConsentRefreshState struct {
	old      relayDirectConsentTerms
	route    relayVerifiedDirectRoutePairConsent
	rosters  [2]storedRelayRoster
	deadline time.Time
}

// Read only the current authority snapshot for the exact completed pair.
// Discovery may use equal roster heads. Issuing a refresh requires a change.
func (publisher relayDirectConsentPublisher) readSamePairConsentRefreshState(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, anchorDigest string,
) (relaySamePairConsentRefreshState, error) {
	denied := relaySamePairConsentRefreshState{}
	if publisher.gate == nil || tx == nil || !publisher.limits.valid(publisher.gate.authority.maxRows) {
		return denied, errRelayDirectRouteDenied
	}
	scope := publisher.gate.authority.scope
	anchor, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, anchorDigest)
	if err != nil || strings.HasPrefix(anchor.Key.RequestID, relayDirectReactivationOfferPrefix) {
		return denied, errRelayDirectRouteDenied
	}
	old := anchor.Terms
	digest, err := old.digest(publisher.limits.policy)
	if err != nil || digest != anchorDigest || old.route.ExpiresAtMS <= now.UnixMilli() ||
		!(actor.Device == old.route.First.Device && actor.GrantID == old.route.First.GrantID ||
			actor.Device == old.route.Second.Device && actor.GrantID == old.route.Second.GrantID) {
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

	result := relaySamePairConsentRefreshState{old: old, route: old.route, deadline: time.UnixMilli(old.route.ExpiresAtMS)}
	for i, participant := range [2]*relayDirectRoutePairParticipant{&result.route.First, &result.route.Second} {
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
		result.rosters[i] = roster
		result.route.ExpectedRevisions[i] = permission.Revision
		result.deadline = earlierRelayDeadline(result.deadline, earlierRelayDeadline(grantDeadline, time.UnixMilli(roster.proof.Record.ExpiresMS)))
	}
	if actor != result.route.First && actor != result.route.Second {
		return denied, errRelayDirectRouteDenied
	}
	result.deadline, err = temporarySiblingRouteDeadline(ctx, tx, publisher.gate.runtime.store, scope, anchor,
		[2]relayDirectRoutePairParticipant{result.route.First, result.route.Second}, now, result.deadline)
	if err != nil {
		return denied, err
	}
	return result, nil
}

// The offer key ties one proposal to the old completed consent. The caller
// authenticates the exact device against the same writer snapshot.
func (publisher relayDirectConsentPublisher) issueSamePairConsentRefresh(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, anchorDigest string, window relayDirectConsentIssueWindow, maxOffers int,
) (relayDirectConsentTerms, error) {
	if !validHexID(window.challenge, 64) || maxOffers < 1 || maxOffers > publisher.gate.authority.maxRows {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	scope := publisher.gate.authority.scope
	record, err := loadRelayDirectConsentRefresh(ctx, tx, scope, anchorDigest)
	replacing := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return relayDirectConsentTerms{}, err
	}

	var previous relayDirectConsentOffer
	if replacing {
		previous, err = publisher.loadSamePairRefreshOffer(ctx, tx, record)
		if err != nil {
			return relayDirectConsentTerms{}, err
		}
		if record.confirmations == 3 || previous.Terms.challengeExpires > now.UnixMilli() {
			if err := publisher.checkSamePairRefresh(ctx, tx, now, actor, record, previous.Terms); err != nil {
				return relayDirectConsentTerms{}, err
			}
			return previous.Terms, errRelayDirectConsentUnchanged
		}
	}

	// The existing canonical consent digest binds this challenge along with
	// the exact participants, revisions, grants, expiry and Relay generation.
	window.challenge, err = relayDirectConsentDigest("pawtalk-relay-direct-consent-refresh-v1", anchorDigest, window.challenge)
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	terms, err := publisher.prepareSamePairConsentRefresh(ctx, tx, now, actor, anchorDigest, window)
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	key := relaypolicy.FriendRequestInboxKey{
		RequesterID: terms.route.First.Device.ProfileID, RequestID: relayDirectRefreshOfferPrefix + anchorDigest,
	}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	offer := relayDirectConsentOffer{Key: key, Terms: terms, Digest: digest}
	if !offer.valid() {
		return relayDirectConsentTerms{}, errRelayDirectRouteDenied
	}
	var result sql.Result
	if replacing {
		result, err = tx.ExecContext(ctx, `UPDATE main.relay_direct_consent_offers
			SET terms_digest=?,first_roster=?,second_roster=?,expires_at_ms=?,policy_expires_at_ms=?,challenge=?,challenge_expires_at_ms=?
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND terms_digest=?`,
			digest, terms.route.First.RosterHead, terms.route.Second.RosterHead, terms.route.ExpiresAtMS,
			terms.route.PolicyExpiresAtMS, terms.challenge, terms.challengeExpires, scope.RelayID, scope.GenerationID,
			key.RequesterID, key.RequestID, previous.Digest)
	} else {
		result, err = insertRelayDirectConsentOffer(ctx, tx, offer, maxOffers)
	}
	if err != nil {
		return relayDirectConsentTerms{}, err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return relayDirectConsentTerms{}, errors.Join(errRelayDirectRouteDenied, err)
	}
	if err := saveRelayDirectConsentRefresh(ctx, tx, scope,
		relayDirectConsentRefreshRecord{anchorDigest: anchorDigest, digest: digest}, maxOffers); err != nil {
		return relayDirectConsentTerms{}, err
	}
	return terms, nil
}

func (publisher relayDirectConsentPublisher) loadSamePairRefreshOffer(ctx context.Context, tx *sql.Tx,
	record relayDirectConsentRefreshRecord,
) (relayDirectConsentOffer, error) {
	offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, publisher.gate.authority.scope, record.digest)
	if err != nil || offer.Key.RequestID != relayDirectRefreshOfferPrefix+record.anchorDigest ||
		offer.Key.RequesterID != offer.Terms.route.First.Device.ProfileID {
		return relayDirectConsentOffer{}, errRelayDirectRouteDenied
	}
	digest, err := offer.Terms.digest(publisher.limits.policy)
	if err != nil || digest != record.digest {
		return relayDirectConsentOffer{}, errRelayDirectRouteDenied
	}
	return offer, nil
}

func (publisher relayDirectConsentPublisher) checkSamePairRefresh(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, record relayDirectConsentRefreshRecord, terms relayDirectConsentTerms,
) error {
	route := terms.route
	if actor != route.First && actor != route.Second {
		return errRelayDirectRouteDenied
	}
	if record.confirmations == 3 {
		live, err := loadRelayDirectConsent(ctx, tx, terms.pair())
		if err != nil || live.digest != record.digest || live.fence != terms.fence {
			return errRelayDirectRouteDenied
		}
		authorize := authorizeConsentManagedRelayDirectRouteForStore(publisher.limits.policy, publisher.gate.runtime.store)
		address := directRoutePairAddresses(route.First.Device, route.Second.Device)[0]
		window, err := authorize(ctx, tx, route.Scope, address, now)
		if err != nil || window.Revision != route.ExpectedRevisions[0]+1 {
			return errRelayDirectRouteDenied
		}
		return nil
	}
	window := relayDirectConsentIssueWindow{
		challenge: terms.challenge, challengeEnds: time.UnixMilli(terms.challengeExpires),
		leaseEnds: time.UnixMilli(route.ExpiresAtMS), policyEnds: time.UnixMilli(route.PolicyExpiresAtMS),
	}
	eligible, err := publisher.prepareSamePairConsentRefresh(ctx, tx, now, actor, record.anchorDigest, window)
	if err != nil || eligible != terms {
		return errRelayDirectRouteDenied
	}
	return nil
}

// Both fresh halves are stored separately from the historical consent. The
// second half installs both directions and replaces the live consent in one
// host-fenced transaction. Revocation remains on the existing pair ledger.
func (publisher relayDirectConsentPublisher) confirmSamePairConsentRefresh(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, anchorDigest, digest string,
) (bool, error) {
	scope := publisher.gate.authority.scope
	record, err := loadRelayDirectConsentRefresh(ctx, tx, scope, anchorDigest)
	if err != nil || record.digest != digest {
		return false, errRelayDirectRouteDenied
	}
	offer, err := publisher.loadSamePairRefreshOffer(ctx, tx, record)
	if err != nil {
		return false, err
	}
	terms := offer.Terms
	if err := publisher.checkSamePairRefresh(ctx, tx, now, actor, record, terms); err != nil {
		return false, err
	}
	mask := 1
	if actor == terms.route.Second {
		mask = 2
	}
	if record.confirmations&mask != 0 {
		return record.confirmations == 3, errRelayDirectConsentUnchanged
	}
	record.confirmations |= mask
	if record.confirmations == 3 {
		pair := terms.pair()
		prior, err := loadRelayDirectConsent(ctx, tx, pair)
		if err != nil || prior.digest != anchorDigest || prior.fence != terms.fence {
			return false, errRelayDirectRouteDenied
		}
		changed, err := storeRelayDirectRoutePair(ctx, tx, scope, now, terms.route)
		if err != nil || !changed {
			return false, errors.Join(errRelayDirectRouteDenied, err)
		}
		prior.digest = digest
		prior.challenge = terms.challenge
		prior.challengeEnds = terms.challengeExpires
		if err := saveRelayDirectConsent(ctx, tx, pair, prior, true, publisher.limits.maxPairs); err != nil {
			return false, err
		}
	}
	if err := saveRelayDirectConsentRefresh(ctx, tx, scope, record, publisher.gate.authority.maxRows); err != nil {
		return false, err
	}
	return record.confirmations == 3, nil
}
