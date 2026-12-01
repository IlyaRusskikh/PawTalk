package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayCandidateConsentTable = "relay_candidate_consents"
const relayCandidateConsentOfferPrefix = "candidate:"
const relayCandidateConsentHeader = "PawTalk-Route-Candidate-Consent"

type relayCandidateConsentCredentialReply struct {
	Credential string `json:"credential"`
}

const relayCandidateConsentSchema = `CREATE TABLE IF NOT EXISTS main.relay_candidate_consents (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, rendezvous_digest TEXT NOT NULL,
	first_profile TEXT NOT NULL, first_device TEXT NOT NULL, first_grant TEXT NOT NULL, first_roster TEXT NOT NULL,
	peer_profile TEXT NOT NULL, peer_device TEXT NOT NULL, expires_at_ms INTEGER NOT NULL,
	terms_digest TEXT NOT NULL,
	PRIMARY KEY (relay_id,generation_id,rendezvous_digest)
) STRICT, WITHOUT ROWID`

type relayCandidateConsentPolicy struct {
	maxPending, maxPendingPerProfile, maxOffers int
	ttl                                         time.Duration
}

func (policy relayCandidateConsentPolicy) valid(maxRows int) bool {
	return policy.maxPending > 0 && policy.maxPending <= maxRows &&
		policy.maxPendingPerProfile > 0 && policy.maxPendingPerProfile <= policy.maxPending &&
		policy.maxOffers > 0 && policy.maxOffers <= maxRows &&
		policy.ttl.Milliseconds() > 0 && policy.ttl <= relaypolicy.MaxFriendRequestLifetime
}

func (mailbox relayDeviceMailbox) candidateConsentEnabled() bool {
	return mailbox.directConsentIssueHTTPEnabled() && mailbox.directConsent.candidate != nil &&
		mailbox.directConsent.candidate.valid(mailbox.gate.authority.maxRows)
}

type relayCandidateConsentJoin struct {
	first       relayDirectRoutePairParticipant
	peer        relayDirectRoutePairDevice
	expiresAtMS int64
	termsDigest string
}

type relayCandidateConsentReply struct {
	Status               string `json:"status"`
	Digest               string `json:"digest,omitempty"`
	ChallengeExpiresAtMS int64  `json:"challengeExpiresAtMs,omitempty"`
	RouteExpiresAtMS     int64  `json:"routeExpiresAtMs,omitempty"`
}

func readRelayCandidateConsentJoin(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	rendezvous string,
) (relayCandidateConsentJoin, error) {
	var joined relayCandidateConsentJoin
	present, err := relayStrictRouteTablePresent(ctx, tx, relayCandidateConsentTable)
	if err != nil {
		return joined, err
	}
	if !present {
		return joined, sql.ErrNoRows
	}
	err = tx.QueryRowContext(ctx, `SELECT first_profile,first_device,first_grant,first_roster,
		peer_profile,peer_device,expires_at_ms,terms_digest FROM main.relay_candidate_consents
		WHERE relay_id=? AND generation_id=? AND rendezvous_digest=?`, scope.RelayID, scope.GenerationID, rendezvous).
		Scan(&joined.first.Device.ProfileID, &joined.first.Device.DeviceID, &joined.first.GrantID, &joined.first.RosterHead,
			&joined.peer.ProfileID, &joined.peer.DeviceID, &joined.expiresAtMS, &joined.termsDigest)
	return joined, err
}

func storeRelayCandidateConsentJoin(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	rendezvous string, nowMS int64, joined relayCandidateConsentJoin, policy relayCandidateConsentPolicy,
) error {
	if _, err := tx.ExecContext(ctx, relayCandidateConsentSchema); err != nil {
		return err
	}
	// The authenticated descriptor carries an immutable deadline. Once a row
	// is pruned, the same expired approval can never start another attempt.
	if _, err := tx.ExecContext(ctx, `DELETE FROM main.relay_candidate_consents
		WHERE relay_id=? AND generation_id=? AND expires_at_ms<=?`, scope.RelayID, scope.GenerationID, nowMS); err != nil {
		return err
	}
	first := joined.first
	return relayCandidateConsentSingleRow(tx.ExecContext(ctx, `INSERT INTO main.relay_candidate_consents
		(relay_id,generation_id,rendezvous_digest,first_profile,first_device,first_grant,first_roster,peer_profile,peer_device,expires_at_ms,terms_digest)
		SELECT ?,?,?,?,?,?,?,?,?,?,''
		WHERE (SELECT count(*) FROM main.relay_candidate_consents WHERE relay_id=? AND generation_id=?)<?
		  AND (SELECT count(*) FROM main.relay_candidate_consents WHERE relay_id=? AND generation_id=? AND first_profile=?)<?`,
		scope.RelayID, scope.GenerationID, rendezvous, first.Device.ProfileID, first.Device.DeviceID,
		first.GrantID, first.RosterHead, joined.peer.ProfileID, joined.peer.DeviceID, joined.expiresAtMS,
		scope.RelayID, scope.GenerationID, policy.maxPending, scope.RelayID, scope.GenerationID,
		first.Device.ProfileID, policy.maxPendingPerProfile))
}

func relayCandidateConsentSingleRow(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.Join(errRelayDirectRouteDenied, err)
	}
	return nil
}

func (mailbox relayDeviceMailbox) joinCandidateConsentHTTP(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, binding [32]byte, credential string, reply func(any) error,
) error {
	if !mailbox.candidateConsentEnabled() {
		return errRelayDirectRouteDenied
	}
	gate, policy := mailbox.gate, mailbox.directConsent
	scope := gate.authority.scope
	publisher := relayDirectConsentPublisher{gate: gate, limits: policy.limits}
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	challenge, err := randomHex(32)
	if err != nil {
		return err
	}
	issuedAt := gate.clock()
	expires := time.UnixMilli(request.expiresAtMS)
	window := relayDirectConsentIssueWindow{challenge: challenge,
		challengeEnds: earlierRelayDeadline(issuedAt.Add(policy.limits.challengeTTL), expires),
		leaseEnds:     issuedAt.Add(policy.limits.maxLease), policyEnds: issuedAt.Add(policy.limits.maxLease)}
	peer := relayDirectRoutePairDevice{ProfileID: request.peerProfileID, DeviceID: request.peerDeviceID}
	waiting := relayCandidateConsentReply{Status: "waiting"}
	var response relayCandidateConsentReply
	var deadline time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		now := gate.clock()
		actor, sessionExpiry, err := publisher.resolveDeviceConsentSession(ctx, tx, binding, credential)
		if err != nil || actor.Device.ProfileID == peer.ProfileID || !now.Before(expires) ||
			expires.After(issuedAt.Add(policy.candidate.ttl)) || sessionExpiry <= now.UnixMilli() {
			return errRelayDirectRouteDenied
		}
		rendezvous, err := relayCandidateConsentIdentity(scope, actor.Device, peer, request.rendezvousID, request.expiresAtMS)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(time.UnixMilli(sessionExpiry), expires)
		joined, err := readRelayCandidateConsentJoin(ctx, tx, scope, rendezvous)
		if errors.Is(err, sql.ErrNoRows) {
			if gate.pausedIngress != nil {
				return errRelayIngressPaused
			}
			if err := chargeRelayNewContact(ctx, actor.Device.ProfileID, actor.Device.DeviceID); err != nil {
				return err
			}
			response = waiting
			return storeRelayCandidateConsentJoin(ctx, tx, scope, rendezvous, issuedAt.UnixMilli(),
				relayCandidateConsentJoin{first: actor, peer: peer, expiresAtMS: request.expiresAtMS}, *policy.candidate)
		}
		if err != nil {
			return err
		}
		if joined.expiresAtMS != request.expiresAtMS {
			return errRelayDirectRouteDenied
		}
		same := actor == joined.first && peer == joined.peer
		reverse := actor.Device == joined.peer && peer == joined.first.Device
		if !same && !reverse {
			return errRelayDirectRouteDenied
		}
		if joined.termsDigest != "" {
			offer, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, joined.termsDigest)
			if err != nil || offer.Key != candidateConsentOfferKey(joined, rendezvous) {
				return errRelayDirectRouteDenied
			}
			current, err := mailbox.reusableConsentOffer(ctx, tx, now, actor, offer)
			if err != nil || current.IsZero() {
				return errRelayDirectRouteDenied
			}
			response = candidateConsentReady(offer.Terms, offer.Digest)
			deadline = earlierRelayDeadline(deadline, current)
			return errRelayDirectConsentUnchanged
		}
		if same {
			response = waiting
			return errRelayDirectConsentUnchanged
		}
		if gate.pausedIngress != nil {
			return errRelayIngressPaused
		}
		if err := chargeRelayNewContact(ctx, actor.Device.ProfileID, actor.Device.DeviceID); err != nil {
			return err
		}
		if err := pruneUnusedRelayCandidateOffers(ctx, tx, scope, issuedAt.UnixMilli()); err != nil {
			return err
		}
		terms, digest, err := mailbox.createCandidateConsentTerms(ctx, tx, now, publisher, joined, actor, rendezvous, window)
		if err != nil {
			return err
		}
		response = candidateConsentReady(terms, digest)
		deadline = earlierRelayDeadline(deadline, time.UnixMilli(terms.challengeExpires))
		return relayCandidateConsentSingleRow(tx.ExecContext(ctx, `UPDATE main.relay_candidate_consents
			SET terms_digest=? WHERE relay_id=? AND generation_id=? AND rendezvous_digest=? AND terms_digest=''`,
			digest, scope.RelayID, scope.GenerationID, rendezvous))
	})
	if err != nil && !errors.Is(err, errRelayDirectConsentUnchanged) {
		return err
	}
	remaining := deadline.Sub(gate.clock())
	if remaining <= 0 || response.Status == "" {
		return errRelayDirectRouteDenied
	}
	handoff, cancel := context.WithTimeout(held, remaining)
	defer cancel()
	return relayMailboxHandoff(handoff, controller, func() error { return reply(response) })
}

func relayCandidateConsentIdentity(scope relaypolicy.FriendCodeScope, first, second relayDirectRoutePairDevice,
	nonce string, expiresAtMS int64,
) (string, error) {
	if first.ProfileID > second.ProfileID {
		first, second = second, first
	}
	return relayDirectConsentDigest("pawtalk-relay-candidate-rendezvous-v1", scope.RelayID, scope.GenerationID,
		nonce, first.ProfileID, first.DeviceID, second.ProfileID, second.DeviceID, strconv.FormatInt(expiresAtMS, 10))
}

func candidateConsentOfferKey(joined relayCandidateConsentJoin, rendezvous string) relaypolicy.FriendRequestInboxKey {
	return relaypolicy.FriendRequestInboxKey{RequesterID: joined.first.Device.ProfileID, RequestID: relayCandidateConsentOfferPrefix + rendezvous}
}

func candidateConsentReady(terms relayDirectConsentTerms, digest string) relayCandidateConsentReply {
	return relayCandidateConsentReply{Status: "ready", Digest: digest, ChallengeExpiresAtMS: terms.challengeExpires,
		RouteExpiresAtMS: terms.route.ExpiresAtMS}
}

func (mailbox relayDeviceMailbox) createCandidateConsentTerms(ctx context.Context, tx *sql.Tx, now time.Time,
	publisher relayDirectConsentPublisher, joined relayCandidateConsentJoin, actor relayDirectRoutePairParticipant,
	rendezvous string, window relayDirectConsentIssueWindow,
) (relayDirectConsentTerms, string, error) {
	first, second := joined.first, actor
	if first.Device.ProfileID > second.Device.ProfileID {
		first, second = second, first
	}
	scope := publisher.gate.authority.scope
	pair := relayDirectConsentPair{scope, first.Device, second.Device}
	reject := relayDirectConsentTerms{}
	if !pair.valid() {
		return reject, "", errRelayDirectRouteDenied
	}
	for _, participant := range []relayDirectRoutePairParticipant{first, second} {
		expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), participant.Device.ProfileID, participant.GrantID)
		if err != nil {
			return reject, "", errRelayDirectRouteDenied
		}
		window.leaseEnds = earlierRelayDeadline(window.leaseEnds, time.UnixMilli(expiry))
	}
	terms := relayDirectConsentTerms{
		route: relayVerifiedDirectRoutePairConsent{Scope: scope, First: first, Second: second,
			ExpiresAtMS: window.leaseEnds.UnixMilli(), PolicyExpiresAtMS: window.policyEnds.UnixMilli()},
		challenge:        window.challenge,
		challengeExpires: earlierRelayDeadline(window.challengeEnds, window.leaseEnds.Add(-time.Millisecond)).UnixMilli(),
	}
	// This is an independent initial B permission. A previous B revocation or
	// active B consent cannot be renewed through the candidate flow.
	if err := publisher.verifyTerms(ctx, tx, now, pair, terms); err != nil {
		return reject, "", err
	}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		return reject, "", err
	}
	stored, err := storeRelayDirectConsentOffer(ctx, tx, candidateConsentOfferKey(joined, rendezvous),
		terms, digest, mailbox.directConsent.candidate.maxOffers, now)
	if err != nil || !stored {
		return reject, "", errors.Join(errRelayDirectRouteDenied, err)
	}
	return terms, digest, nil
}

func pruneUnusedRelayCandidateOffers(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, atMS int64) error {
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentOfferTable)
	if err != nil || !present {
		return err
	}
	consents, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable)
	if err != nil {
		return err
	}
	routes, err := relayStrictRouteTablePresent(ctx, tx, relayDirectRoutePermissionTable)
	if err != nil {
		return err
	}
	query := `DELETE FROM main.relay_direct_consent_offers AS o
		WHERE o.relay_id=? AND o.generation_id=? AND o.request_id GLOB 'candidate:*'
		  AND o.challenge_expires_at_ms<=? AND o.expires_at_ms<=?`
	if consents {
		query += ` AND NOT EXISTS (SELECT 1 FROM main.relay_direct_route_consent c
			WHERE c.relay_id=o.relay_id AND c.generation_id=o.generation_id AND
			  c.first_profile=o.first_profile AND c.first_device=o.first_device AND
			  c.second_profile=o.second_profile AND c.second_device=o.second_device)`
	}
	if routes {
		query += ` AND NOT EXISTS (SELECT 1 FROM main.relay_direct_route_permissions p
			WHERE p.relay_id=o.relay_id AND p.generation_id=o.generation_id AND
			  ((p.sender_id=o.first_profile AND p.sender_device_id=o.first_device AND
			    p.recipient_id=o.second_profile AND p.recipient_device_id=o.second_device) OR
			   (p.sender_id=o.second_profile AND p.sender_device_id=o.second_device AND
			    p.recipient_id=o.first_profile AND p.recipient_device_id=o.first_device)))`
	}
	// Any consent record or directional state keeps the offer as evidence.
	// Only never-confirmed, fully expired candidate terms can be collected here.
	_, err = tx.ExecContext(ctx, query, scope.RelayID, scope.GenerationID, atMS, atMS)
	return err
}
