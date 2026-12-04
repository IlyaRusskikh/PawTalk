package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayDirectConsentTable = "relay_direct_route_consent"

const relayDirectConsentSchema = `CREATE TABLE IF NOT EXISTS main.relay_direct_route_consent (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
	first_profile TEXT NOT NULL, first_device TEXT NOT NULL,
	second_profile TEXT NOT NULL, second_device TEXT NOT NULL,
	fence INTEGER NOT NULL CHECK (fence >= 0),
	terms_digest TEXT NOT NULL,
	challenge TEXT NOT NULL,
	challenge_expires_at_ms INTEGER NOT NULL,
	confirmations INTEGER NOT NULL CHECK (confirmations BETWEEN 0 AND 3),
	revocation_digest TEXT NOT NULL CHECK (length(revocation_digest) IN (0,64)),
	PRIMARY KEY (relay_id,generation_id,first_profile,first_device,second_profile,second_device),
	CHECK (first_profile < second_profile),
	CHECK ((confirmations = 0 AND terms_digest = '' AND challenge = '' AND challenge_expires_at_ms = 0)
	    OR (confirmations != 0 AND length(terms_digest) = 64 AND length(challenge) = 64 AND challenge_expires_at_ms > 0))
) STRICT, WITHOUT ROWID`

var errRelayDirectConsentUnchanged = errors.New("Relay consent was already recorded")

type relayDirectConsentLimits struct {
	maxPairs     int
	challengeTTL time.Duration
	maxLease     time.Duration
	policy       string
}

func (limits relayDirectConsentLimits) valid(maxRows int) bool {
	return limits.maxPairs > 0 && limits.maxPairs <= maxRows && validHexID(limits.policy, 64) &&
		limits.challengeTTL.Milliseconds() > 0 && limits.maxLease.Milliseconds() > 0
}

// Only a trusted issuer constructs terms. In particular, the policy revision
// is taken from the issuer, not an authority claim supplied by a client.
// A future wire adapter must match each client's local intent and authenticate
// its control credential in the same writer snapshot via authenticate.
type relayDirectConsentTerms struct {
	route            relayVerifiedDirectRoutePairConsent
	challenge        string
	challengeExpires int64
	fence            int64
}

type relayDirectConsentActor func(context.Context, *sql.Tx) (relayDirectRoutePairParticipant, error)

type relayDirectConsentPair struct {
	scope         relaypolicy.FriendCodeScope
	first, second relayDirectRoutePairDevice
}

func (pair relayDirectConsentPair) valid() bool {
	return pair.first.ProfileID < pair.second.ProfileID && validHexID(pair.scope.RelayID, 64) &&
		validHexID(pair.scope.GenerationID, 64) && validRelayDirectPair(directRoutePairAddresses(pair.first, pair.second)[0])
}

func (pair relayDirectConsentPair) key() []any {
	return []any{pair.scope.RelayID, pair.scope.GenerationID, pair.first.ProfileID, pair.first.DeviceID,
		pair.second.ProfileID, pair.second.DeviceID}
}

func (terms relayDirectConsentTerms) pair() relayDirectConsentPair {
	return relayDirectConsentPair{terms.route.Scope, terms.route.First.Device, terms.route.Second.Device}
}

func (terms relayDirectConsentTerms) digest(policy string) (string, error) {
	route := terms.route
	return relayDirectConsentDigest("pawtalk-relay-direct-consent-v1", route.Scope.RelayID, route.Scope.GenerationID,
		route.First.Device.ProfileID, route.First.Device.DeviceID, route.First.GrantID, route.First.RosterHead,
		route.Second.Device.ProfileID, route.Second.Device.DeviceID, route.Second.GrantID, route.Second.RosterHead,
		strconv.FormatInt(route.ExpectedRevisions[0], 10), strconv.FormatInt(route.ExpectedRevisions[1], 10),
		strconv.FormatInt(route.ExpiresAtMS, 10), strconv.FormatInt(route.PolicyExpiresAtMS, 10),
		policy, terms.challenge, strconv.FormatInt(terms.challengeExpires, 10), strconv.FormatInt(terms.fence, 10))
}

func relayDirectConsentDigest(fields ...string) (string, error) {
	encoded, err := signatureFrame(fields...)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

type relayDirectConsentRecord struct {
	fence         int64
	digest        string
	challenge     string
	challengeEnds int64
	confirmations int
	revocation    string
}

const relayDirectConsentWhere = ` WHERE relay_id=? AND generation_id=? AND first_profile=?
	AND first_device=? AND second_profile=? AND second_device=?`

func loadRelayDirectConsent(ctx context.Context, tx *sql.Tx, pair relayDirectConsentPair) (relayDirectConsentRecord, error) {
	var record relayDirectConsentRecord
	err := tx.QueryRowContext(ctx, `SELECT fence,terms_digest,challenge,challenge_expires_at_ms,confirmations,revocation_digest
		FROM main.relay_direct_route_consent`+relayDirectConsentWhere, pair.key()...).Scan(&record.fence, &record.digest,
		&record.challenge, &record.challengeEnds, &record.confirmations, &record.revocation)
	return record, err
}

func saveRelayDirectConsent(ctx context.Context, tx *sql.Tx, pair relayDirectConsentPair,
	record relayDirectConsentRecord, present bool, maxPairs int) error {
	values := []any{record.fence, record.digest, record.challenge, record.challengeEnds, record.confirmations, record.revocation}
	var result sql.Result
	var err error
	if present {
		result, err = tx.ExecContext(ctx, `UPDATE main.relay_direct_route_consent
			SET fence=?,terms_digest=?,challenge=?,challenge_expires_at_ms=?,confirmations=?,revocation_digest=?`+
			relayDirectConsentWhere, append(values, pair.key()...)...)
	} else {
		result, err = tx.ExecContext(ctx, `INSERT INTO main.relay_direct_route_consent
			(relay_id,generation_id,first_profile,first_device,second_profile,second_device,
			 fence,terms_digest,challenge,challenge_expires_at_ms,confirmations,revocation_digest)
			SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM main.relay_direct_route_consent
			WHERE relay_id=? AND generation_id=?) < ?`,
			append(append(pair.key(), values...), pair.scope.RelayID, pair.scope.GenerationID, maxPairs)...)
	}
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return errRelayDirectRouteDenied
	}
	return err
}

// This publisher shares the same journal and authority fence as ordinary route
// mutations when explicitly used by an authorized control path.
type relayDirectConsentPublisher struct {
	gate   *relayAuthorityGate
	limits relayDirectConsentLimits
}

func (publisher relayDirectConsentPublisher) change(ctx context.Context, pair relayDirectConsentPair,
	mutate func(context.Context, *sql.Tx, time.Time) error) error {
	gate, limits := publisher.gate, publisher.limits
	if gate == nil || gate.runtime == nil || !pair.valid() || pair.scope != gate.authority.scope ||
		!limits.valid(gate.authority.maxRows) {
		return errRelayDirectRouteDenied
	}
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	defer fence.Unlock()
	_, observation, err := gate.observeCurrent(ctx)
	if err != nil {
		return err
	}
	operation, err := randomHex(32)
	if err != nil {
		return err
	}
	_, err = gate.changeObserved(ctx, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, relayDirectConsentSchema); err != nil {
			return err
		}
		// The same mutation runs again after Manager PREPARE. Its persisted
		// values come from the terms, while freshness must hold for both writes.
		return mutate(ctx, tx, gate.clock())
	})
	if errors.Is(err, errRelayDirectConsentUnchanged) {
		return nil
	}
	return err
}

func (publisher relayDirectConsentPublisher) confirm(ctx context.Context, terms relayDirectConsentTerms,
	actor relayDirectRoutePairDevice, authenticate relayDirectConsentActor) (bool, error) {
	if authenticate == nil {
		return false, errRelayDirectRouteDenied
	}
	return publisher.confirmAuthenticated(ctx, terms, func(ctx context.Context, tx *sql.Tx) (relayDirectRoutePairParticipant, error) {
		actual, err := authenticate(ctx, tx)
		if err != nil || actual.Device != actor {
			return relayDirectRoutePairParticipant{}, errRelayDirectRouteDenied
		}
		return actual, nil
	})
}

func (publisher relayDirectConsentPublisher) confirmAuthenticated(ctx context.Context, terms relayDirectConsentTerms,
	authenticate relayDirectConsentActor) (bool, error) {
	return publisher.confirmAuthenticatedInScope(ctx, terms, authenticate, nil)
}

func (publisher relayDirectConsentPublisher) confirmAuthenticatedInScope(ctx context.Context, terms relayDirectConsentTerms,
	authenticate relayDirectConsentActor, authorizeNewVote func(context.Context, *sql.Tx, time.Time) error,
) (bool, error) {
	pair := terms.pair()
	if authenticate == nil || !validHexID(terms.challenge, 64) || terms.fence < 0 || terms.fence >= relayHostSafeInteger {
		return false, errRelayDirectRouteDenied
	}
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		return false, err
	}
	committed := false
	err = publisher.change(ctx, pair, func(ctx context.Context, tx *sql.Tx, now time.Time) error {
		actual, err := authenticate(ctx, tx)
		if err != nil {
			return errRelayDirectRouteDenied
		}
		var actorMask int
		switch actual {
		case terms.route.First:
			actorMask = 1
		case terms.route.Second:
			actorMask = 2
		default:
			return errRelayDirectRouteDenied
		}
		record, err := loadRelayDirectConsent(ctx, tx, pair)
		present := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if record.fence != terms.fence {
			return errRelayDirectRouteDenied
		}
		if (record.confirmations == 1 || record.confirmations == 2) && record.challengeEnds <= now.UnixMilli() {
			if record.challenge == terms.challenge {
				return errRelayDirectRouteDenied
			}
			// Replacement starts with only the new actor's confirmation.
			record = relayDirectConsentRecord{fence: record.fence, revocation: record.revocation}
		}
		if record.digest != "" && record.digest != digest {
			return errRelayDirectRouteDenied
		}
		if record.confirmations&actorMask != 0 {
			committed = record.confirmations == 3
			return errRelayDirectConsentUnchanged
		}
		if publisher.gate.pausedIngress != nil {
			return errRelayIngressPaused
		}
		if authorizeNewVote != nil {
			if err := authorizeNewVote(ctx, tx, now); err != nil {
				return err
			}
		}
		if err := publisher.verifyTerms(ctx, tx, now, pair, terms); err != nil {
			return err
		}
		record.digest = digest
		record.challenge = terms.challenge
		record.challengeEnds = terms.challengeExpires
		record.confirmations |= actorMask
		if record.confirmations == 3 {
			changed, err := storeRelayDirectRoutePair(ctx, tx, pair.scope, now, terms.route)
			if err != nil || !changed {
				return errors.Join(errRelayDirectRouteDenied, err)
			}
			committed = true
		}
		return saveRelayDirectConsent(ctx, tx, pair, record, present, publisher.limits.maxPairs)
	})
	return committed && err == nil, err // Historical success; read the live route separately.
}

func (publisher relayDirectConsentPublisher) verifyTerms(ctx context.Context, tx *sql.Tx, now time.Time,
	pair relayDirectConsentPair, terms relayDirectConsentTerms) error {
	route, limits := terms.route, publisher.limits
	addresses := directRoutePairAddresses(pair.first, pair.second)
	if !validDirectRoutePairMutation(tx, pair.scope, now, addresses[0], route.ExpectedRevisions) ||
		terms.challengeExpires <= now.UnixMilli() || terms.challengeExpires > now.Add(limits.challengeTTL).UnixMilli() ||
		route.ExpiresAtMS <= terms.challengeExpires || route.ExpiresAtMS > route.PolicyExpiresAtMS ||
		route.PolicyExpiresAtMS > now.Add(limits.maxLease).UnixMilli() {
		return errRelayDirectRouteDenied
	}
	for _, participant := range []relayDirectRoutePairParticipant{route.First, route.Second} {
		roster, err := loadRelayRoster(ctx, tx, pair.scope, participant.Device.ProfileID)
		if err != nil || roster.head != participant.RosterHead {
			return errRelayDirectRouteDenied
		}
		grantExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), participant.Device.ProfileID, participant.GrantID)
		if err != nil || grantExpiry < route.ExpiresAtMS {
			return errRelayDirectRouteDenied
		}
	}
	if _, err := directRouteRosterDeadline(ctx, tx, pair.scope, addresses[0], now); err != nil {
		return err
	}
	current, err := loadDirectRoutePair(ctx, tx, pair.scope, addresses)
	if err != nil {
		return err
	}
	if [2]int64{current[0].Revision, current[1].Revision} != route.ExpectedRevisions {
		return errRelayDirectRouteDenied
	}
	return nil
}

// Invalidation consumes the epoch even if no route has been installed. A
// caller must authenticate a currently authorized control actor, which need
// not hold the same grant used to send a message on the affected route.
func (publisher relayDirectConsentPublisher) invalidate(ctx context.Context, pair relayDirectConsentPair,
	expectedFence int64, operation string, authenticate relayDirectConsentActor) error {
	if authenticate == nil || !validHexID(operation, 64) || expectedFence < 0 || expectedFence >= relayHostSafeInteger-1 {
		return errRelayDirectRouteDenied
	}
	return publisher.change(ctx, pair, func(ctx context.Context, tx *sql.Tx, now time.Time) error {
		actor, err := authenticate(ctx, tx)
		if err != nil || (actor.Device != pair.first && actor.Device != pair.second) {
			return errRelayDirectRouteDenied
		}
		revocation, err := relayDirectConsentDigest("pawtalk-relay-direct-revoke-v1", operation, actor.Device.ProfileID, actor.Device.DeviceID)
		if err != nil {
			return err
		}
		record, err := loadRelayDirectConsent(ctx, tx, pair)
		present := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if record.fence == expectedFence+1 && record.revocation == revocation {
			return errRelayDirectConsentUnchanged
		}
		if record.fence != expectedFence || record.revocation == revocation {
			return errRelayDirectRouteDenied
		}
		current, err := loadDirectRoutePair(ctx, tx, pair.scope, directRoutePairAddresses(pair.first, pair.second))
		if err != nil {
			return err
		}
		revisions := [2]int64{current[0].Revision, current[1].Revision}
		if revisions != ([2]int64{}) {
			_, err := revokeRelayDirectRoutePair(ctx, tx, pair.scope, now, relayVerifiedDirectRoutePairRevocation{
				Scope: pair.scope, First: pair.first, Second: pair.second, Actor: actor.Device, ExpectedRevisions: revisions,
			})
			if err != nil {
				return err
			}
		}
		return saveRelayDirectConsent(ctx, tx, pair, relayDirectConsentRecord{fence: expectedFence + 1, revocation: revocation}, present,
			publisher.limits.maxPairs)
	})
}
