package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
)

func (mailbox relayDeviceMailbox) siblingConsentHTTPEnabled() bool {
	if !mailbox.directConsentIssueHTTPEnabled() || mailbox.directConsent.sibling == nil {
		return false
	}
	policy := mailbox.directConsent.sibling
	return policy.maxCollections > 0 && policy.maxCollections <= relaySiblingCollectionMaximum &&
		policy.maxCollections <= mailbox.gate.authority.maxRows && policy.collectionTTL.Milliseconds() > 0 &&
		policy.collectionTTL <= mailbox.directConsent.limits.maxLease
}

type relaySiblingCollectionReply struct {
	State       string `json:"state"`
	ExpiresAtMS int64  `json:"expiresAtMs,omitempty"`
	*relayDirectConsentIssueReply
	LocalRosterHead string `json:"localRosterHead,omitempty"`
	PeerRosterHead  string `json:"peerRosterHead,omitempty"`
}

type relaySiblingInvitation struct {
	AttemptID     string `json:"attemptId"`
	Ticket        string `json:"ticket"`
	PeerProfileID string `json:"peerProfileId"`
	PeerDeviceID  string `json:"peerDeviceId"`
	ExpiresAtMS   int64  `json:"expiresAtMs"`
}

func (mailbox relayDeviceMailbox) siblingConsentHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, bearer string, reply func(any) error,
) error {
	if !mailbox.siblingConsentHTTPEnabled() {
		return errRelayDirectRouteDenied
	}
	gate := mailbox.gate
	publisher := relayDirectConsentPublisher{gate: gate, limits: mailbox.directConsent.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()

	var result any
	var deadline, checkedAt time.Time
	lookup := request.op == "lookupAlternateConsentRequest"
	if lookup || request.op == "listSiblingConsentRequests" || request.op == "listAlternateConsentRequests" {
		err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
			if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
				return err
			}
			actor, sessionEnds, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, bearer)
			if err != nil {
				return err
			}
			checkedAt = gate.clock()
			var expires time.Time
			if lookup {
				result, expires, err = mailbox.lookupAlternateConsentRequest(ctx, tx, checkedAt, actor, request)
			} else {
				var items []relaySiblingInvitation
				items, expires, err = mailbox.listSiblingInvitations(ctx, tx, checkedAt, actor, request.op == "listAlternateConsentRequests")
				result = struct {
					Items []relaySiblingInvitation `json:"items"`
				}{items}
			}
			deadline = time.UnixMilli(sessionEnds)
			if !expires.IsZero() {
				deadline = earlierRelayDeadline(deadline, expires)
			}
			if err != nil {
				return err
			}
			return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
		})
	} else {
		operation, randomErr := randomHex(32)
		if randomErr != nil {
			return randomErr
		}
		nonce, randomErr := randomHex(32)
		if randomErr != nil {
			return randomErr
		}
		issued := gate.clock()
		_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
			actor, sessionEnds, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, bearer)
			if err != nil {
				return err
			}
			now := gate.clock()
			checkedAt = now
			var response relaySiblingCollectionReply
			var expires time.Time
			switch request.op {
			case "requestSiblingConsent", "requestAlternateConsent":
				response, expires, err = mailbox.requestSiblingCollection(ctx, tx, now, issued, actor, request, nonce)
			case "acceptSiblingConsent", "acceptAlternateConsent":
				response, expires, err = mailbox.acceptSiblingCollection(ctx, tx, now, issued, actor, request, nonce)
			default:
				return errRelayDirectRouteDenied
			}
			deadline = earlierRelayDeadline(time.UnixMilli(sessionEnds), expires)
			result = response
			return err
		})
	}
	if err != nil && (!errors.Is(err, errRelayDirectConsentUnchanged) || gate.runtime.authorityUncertain) {
		return err
	}
	handoffAt := gate.clock()
	remaining := deadline.Sub(handoffAt)
	if result == nil || remaining <= 0 || handoffAt.UnixMilli() < checkedAt.UnixMilli() {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, remaining)
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
}

func (mailbox relayDeviceMailbox) requestSiblingCollection(ctx context.Context, tx *sql.Tx, now, issued time.Time,
	retained relayDirectRoutePairParticipant, request relayMailboxHTTPRequest, ticket string,
) (relaySiblingCollectionReply, time.Time, error) {
	denied := relaySiblingCollectionReply{}
	alternate := request.op == "requestAlternateConsent"
	if alternate && request.replacesDigest != "" {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	opposite, anchorExpires, err := mailbox.verifyConsentCollectionAnchor(ctx, tx, now, request.anchorDigest, retained, request.siblingDeviceID, alternate)
	if err != nil {
		return denied, time.Time{}, err
	}
	scope := mailbox.gate.authority.scope
	sibling := relayDirectRoutePairDevice{ProfileID: opposite.Device.ProfileID, DeviceID: request.siblingDeviceID}
	witnesses, _, witnessEnds, err := mailbox.temporarySiblingWitnesses(ctx, tx, now, retained, opposite, sibling, alternate)
	if err != nil {
		return denied, time.Time{}, err
	}
	if witnesses != nil {
		anchorExpires = earlierRelayDeadline(anchorExpires, witnessEnds)
	}
	stored, err := loadRelaySiblingCollection(ctx, tx, scope, request.attemptID)
	if err == nil && stored.Alternate != alternate {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	if err == nil && (stored.ExpiresAtMS > now.UnixMilli() || stored.OfferDigest != "") {
		if stored.Retained != retained || stored.Sibling != sibling || stored.SiblingRoster != opposite.RosterHead ||
			stored.AnchorDigest != request.anchorDigest || stored.ReplacesDigest != request.replacesDigest ||
			!sameSiblingWitnesses(stored.TemporaryWitnesses, witnesses) {
			return denied, time.Time{}, errRelayDirectRouteDenied
		}
		if stored.OfferDigest != "" {
			reply, deadline, err := mailbox.siblingCollectionReady(ctx, tx, now, stored, retained)
			if !errors.Is(err, errRelaySiblingOfferChallengeExpired) {
				if alternate {
					deadline = earlierRelayDeadline(deadline, anchorExpires)
				}
				return reply, deadline, err
			}
			if err := mailbox.retireUnconfirmedSiblingCollection(ctx, tx, now, stored); err != nil {
				return denied, time.Time{}, err
			}
		} else {
			if err := checkPendingSiblingCollection(ctx, tx, scope, now, stored); err != nil {
				return denied, time.Time{}, err
			}
			deadline := earlierRelayDeadline(anchorExpires, time.UnixMilli(stored.ExpiresAtMS))
			return relaySiblingCollectionReply{State: "pending", ExpiresAtMS: deadline.UnixMilli()}, deadline, errRelayDirectConsentUnchanged
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return denied, time.Time{}, err
	}
	deadline := earlierRelayDeadline(anchorExpires, issued.Add(mailbox.directConsent.sibling.collectionTTL))
	row := relaySiblingCollection{AttemptID: request.attemptID, Ticket: ticket, AnchorDigest: request.anchorDigest,
		ReplacesDigest: request.replacesDigest, Retained: retained, Sibling: sibling, SiblingRoster: opposite.RosterHead,
		ExpiresAtMS: deadline.UnixMilli(), Alternate: alternate, TemporaryWitnesses: witnesses}
	if err := checkPendingSiblingCollection(ctx, tx, scope, now, row); err != nil {
		return denied, time.Time{}, err
	}
	if mailbox.gate.pausedIngress != nil {
		return denied, time.Time{}, errRelayIngressPaused
	}
	if err := insertRelaySiblingCollection(ctx, tx, scope, row, now, mailbox.directConsent.sibling.maxCollections); err != nil {
		return denied, time.Time{}, err
	}
	return relaySiblingCollectionReply{State: "pending", ExpiresAtMS: deadline.UnixMilli()}, deadline, nil
}

func (mailbox relayDeviceMailbox) acceptSiblingCollection(ctx context.Context, tx *sql.Tx, now, issued time.Time,
	sibling relayDirectRoutePairParticipant, request relayMailboxHTTPRequest, challenge string,
) (relaySiblingCollectionReply, time.Time, error) {
	denied := relaySiblingCollectionReply{}
	scope := mailbox.gate.authority.scope
	row, err := loadRelaySiblingCollection(ctx, tx, scope, request.attemptID)
	if err != nil || row.Alternate != (request.op == "acceptAlternateConsent") ||
		row.Ticket != request.ticket || row.Sibling != sibling.Device || row.SiblingRoster != sibling.RosterHead ||
		row.ExpiresAtMS <= now.UnixMilli() {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	opposite, anchorExpires, err := mailbox.verifyConsentCollectionAnchor(ctx, tx, now, row.AnchorDigest, row.Retained, row.Sibling.DeviceID, row.Alternate)
	if err != nil || opposite.Device.ProfileID != row.Sibling.ProfileID || opposite.RosterHead != row.SiblingRoster {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	witnesses, grant, witnessEnds, err := mailbox.temporarySiblingWitnesses(ctx, tx, now, row.Retained, opposite, row.Sibling, row.Alternate)
	if err != nil || !sameSiblingWitnesses(row.TemporaryWitnesses, witnesses) || witnesses != nil && grant != sibling.GrantID {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	if witnesses != nil {
		anchorExpires = earlierRelayDeadline(anchorExpires, witnessEnds)
	}
	if row.OfferDigest != "" {
		reply, deadline, err := mailbox.siblingCollectionReady(ctx, tx, now, row, sibling)
		if errors.Is(err, errRelaySiblingOfferChallengeExpired) {
			err = errRelayDirectRouteDenied
		}
		if row.Alternate {
			deadline = earlierRelayDeadline(deadline, anchorExpires)
		}
		return reply, deadline, err
	}
	if mailbox.gate.pausedIngress != nil {
		return denied, time.Time{}, errRelayIngressPaused
	}
	publisher := relayDirectConsentPublisher{gate: mailbox.gate, limits: mailbox.directConsent.limits}
	window := relayDirectConsentIssueWindow{challenge: challenge, challengeEnds: issued.Add(publisher.limits.challengeTTL),
		leaseEnds: issued.Add(publisher.limits.maxLease), policyEnds: issued.Add(publisher.limits.maxLease)}
	// Invitation creation authenticated the initiator. The anchor revalidates
	// its exact grant and roster here. Neither invitation operation confirms.
	var offer relayDirectConsentOffer
	if row.Alternate {
		offer, err = mailbox.storeAlternateConsentOffer(ctx, tx, now, publisher, row, sibling, anchorExpires, window)
	} else {
		offer, err = mailbox.storeFirstSiblingConsent(ctx, tx, now, publisher, row.AttemptID, row.AnchorDigest,
			row.ReplacesDigest, anchorExpires, row.Retained, sibling, window)
	}
	if err != nil {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	if err := settleRelaySiblingCollection(ctx, tx, scope, row, offer); err != nil {
		return denied, time.Time{}, err
	}
	return consentCollectionOfferReply(offer, sibling, row.Alternate),
		time.UnixMilli(offer.Terms.challengeExpires), nil
}

func (mailbox relayDeviceMailbox) siblingCollectionReady(ctx context.Context, tx *sql.Tx, now time.Time,
	row relaySiblingCollection, actor relayDirectRoutePairParticipant,
) (relaySiblingCollectionReply, time.Time, error) {
	denied := relaySiblingCollectionReply{}
	offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, mailbox.gate.authority.scope, row.OfferDigest)
	if err != nil || strings.HasPrefix(offer.Key.RequestID, relayDirectReactivationOfferPrefix) ||
		row.Alternate != strings.HasPrefix(offer.Key.RequestID, relayDirectAlternateOfferPrefix) {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	first, second := offer.Terms.route.First, offer.Terms.route.Second
	if first != row.Retained {
		first, second = second, first
	}
	if first != row.Retained || second.Device != row.Sibling || second.RosterHead != row.SiblingRoster {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	deadline, err := mailbox.reusableConsentOffer(ctx, tx, now, actor, offer)
	if err != nil {
		return denied, time.Time{}, errRelayDirectRouteDenied
	}
	if deadline.IsZero() {
		return denied, time.Time{}, errRelaySiblingOfferChallengeExpired
	}
	return consentCollectionOfferReply(offer, actor, row.Alternate),
		deadline, errRelayDirectConsentUnchanged
}

var errRelaySiblingOfferChallengeExpired = errors.New("sibling consent challenge expired before completion")

func (mailbox relayDeviceMailbox) retireUnconfirmedSiblingCollection(ctx context.Context, tx *sql.Tx, now time.Time, row relaySiblingCollection) error {
	scope := mailbox.gate.authority.scope
	if row.ReplacesDigest != "" {
		return errRelayDirectRouteDenied
	}
	if err := checkPendingSiblingCollection(ctx, tx, scope, now, row); err != nil {
		// The collection request has already revalidated the same anchor and
		// enrollment witnesses. Only this offer's expired vote can be cleared.
		if !row.Alternate && (row.TemporaryWitnesses == nil || mailbox.temporarySiblingStore() == nil) {
			return errRelayDirectRouteDenied
		}
		if err := mailbox.clearExpiredCollectionHalf(ctx, tx, now, row); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM main.relay_direct_consent_offers
		WHERE relay_id=? AND generation_id=? AND terms_digest=? AND challenge_expires_at_ms<=?`,
		scope.RelayID, scope.GenerationID, row.OfferDigest, now.UnixMilli())
	if err := relaySiblingCollectionWrite(result, err); err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, `DELETE FROM main.relay_sibling_consent_collections
		WHERE relay_id=? AND generation_id=? AND attempt_id=?`, scope.RelayID, scope.GenerationID, row.AttemptID)
	return relaySiblingCollectionWrite(result, err)
}

func (mailbox relayDeviceMailbox) clearExpiredCollectionHalf(ctx context.Context, tx *sql.Tx, now time.Time,
	row relaySiblingCollection,
) error {
	scope := mailbox.gate.authority.scope
	offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, row.OfferDigest)
	if err != nil {
		return errRelayDirectRouteDenied
	}
	if row.Alternate {
		sealed, err := loadAlternateConsentCollectionForOffer(ctx, tx, scope, offer)
		if err != nil || !sameSiblingCollection(sealed, row) {
			return errRelayDirectRouteDenied
		}
	} else if err := mailbox.verifyTemporarySiblingOffer(ctx, tx, now, offer); err != nil {
		return err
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

func (mailbox relayDeviceMailbox) listSiblingInvitations(ctx context.Context, tx *sql.Tx, now time.Time,
	actor relayDirectRoutePairParticipant, alternate bool,
) ([]relaySiblingInvitation, time.Time, error) {
	items := []relaySiblingInvitation{}
	present, err := relayStrictRouteTablePresent(ctx, tx, relaySiblingConsentCollectionTable)
	if err != nil || !present {
		return items, time.Time{}, err
	}
	scope := mailbox.gate.authority.scope
	rows, err := tx.QueryContext(ctx, `SELECT `+relaySiblingCollectionColumns+`
		FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=? AND target_profile=? AND target_device=?
		AND expires_at_ms>? ORDER BY attempt_id LIMIT ?`, scope.RelayID, scope.GenerationID, actor.Device.ProfileID,
		actor.Device.DeviceID, now.UnixMilli(), mailbox.directConsent.sibling.maxCollections)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	var stored []relaySiblingCollection
	for rows.Next() {
		row, err := decodeRelaySiblingCollection(rows)
		if err != nil {
			return nil, time.Time{}, err
		}
		if row.Alternate == alternate && row.Sibling == actor.Device && row.SiblingRoster == actor.RosterHead && row.OfferDigest == "" {
			stored = append(stored, row)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, time.Time{}, err
	}
	var deadline time.Time
	for _, row := range stored {
		opposite, anchorExpires, err := mailbox.verifyConsentCollectionAnchor(ctx, tx, now, row.AnchorDigest, row.Retained, row.Sibling.DeviceID, row.Alternate)
		if err != nil || opposite.Device.ProfileID != row.Sibling.ProfileID || opposite.RosterHead != row.SiblingRoster {
			continue
		}
		witnesses, grant, witnessEnds, err := mailbox.temporarySiblingWitnesses(ctx, tx, now, row.Retained, opposite, row.Sibling, row.Alternate)
		if err != nil || !sameSiblingWitnesses(row.TemporaryWitnesses, witnesses) || witnesses != nil && grant != actor.GrantID {
			continue
		}
		if witnesses != nil {
			anchorExpires = earlierRelayDeadline(anchorExpires, witnessEnds)
		}
		if checkPendingSiblingCollection(ctx, tx, scope, now, row) != nil {
			continue
		}
		expires := earlierRelayDeadline(anchorExpires, time.UnixMilli(row.ExpiresAtMS))
		if deadline.IsZero() || expires.Before(deadline) {
			deadline = expires
		}
		items = append(items, relaySiblingInvitation{row.AttemptID, row.Ticket, row.Retained.Device.ProfileID,
			row.Retained.Device.DeviceID, expires.UnixMilli()})
	}
	return items, deadline, nil
}
