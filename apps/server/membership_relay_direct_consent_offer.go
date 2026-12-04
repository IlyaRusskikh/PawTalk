package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayDirectConsentOfferTable = "relay_direct_consent_offers"
const relayDirectSiblingOfferPrefix = "sibling:"
const relayDirectRefreshOfferPrefix = "refresh:"
const relayDirectReactivationOfferPrefix = "reactivate:"
const relayDirectAlternateOfferPrefix = "alternate:"

const relayDirectConsentOfferSchema = `CREATE TABLE IF NOT EXISTS main.relay_direct_consent_offers (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
	requester_id TEXT NOT NULL, request_id TEXT NOT NULL, terms_digest TEXT NOT NULL,
	first_profile TEXT NOT NULL, first_device TEXT NOT NULL, first_grant TEXT NOT NULL, first_roster TEXT NOT NULL,
	second_profile TEXT NOT NULL, second_device TEXT NOT NULL, second_grant TEXT NOT NULL, second_roster TEXT NOT NULL,
	first_revision INTEGER NOT NULL, second_revision INTEGER NOT NULL,
	expires_at_ms INTEGER NOT NULL, policy_expires_at_ms INTEGER NOT NULL,
	challenge TEXT NOT NULL, challenge_expires_at_ms INTEGER NOT NULL, fence INTEGER NOT NULL,
	PRIMARY KEY (relay_id,generation_id,requester_id,request_id),
	UNIQUE (relay_id,generation_id,terms_digest)
) STRICT, WITHOUT ROWID`

type relayDirectConsentOffer struct {
	Key    relaypolicy.FriendRequestInboxKey
	Terms  relayDirectConsentTerms
	Digest string
}

func (offer relayDirectConsentOffer) valid() bool {
	terms, key := offer.Terms, offer.Key
	route := terms.route
	return terms.pair().valid() && validRelayStoredConsentOfferID(key.RequestID) &&
		(key.RequesterID == route.First.Device.ProfileID || key.RequesterID == route.Second.Device.ProfileID) &&
		len(route.First.GrantID) > 0 && len(route.First.GrantID) <= 128 && validHexID(route.First.RosterHead, 64) &&
		len(route.Second.GrantID) > 0 && len(route.Second.GrantID) <= 128 && validHexID(route.Second.RosterHead, 64) &&
		route.ExpectedRevisions[0] >= 0 && route.ExpectedRevisions[0] < relayHostSafeInteger &&
		route.ExpectedRevisions[1] >= 0 && route.ExpectedRevisions[1] < relayHostSafeInteger &&
		validHexID(offer.Digest, 64) && validHexID(terms.challenge, 64) &&
		terms.fence >= 0 && terms.fence < relayHostSafeInteger && terms.challengeExpires > 0 &&
		route.ExpiresAtMS > terms.challengeExpires && route.ExpiresAtMS <= route.PolicyExpiresAtMS &&
		route.PolicyExpiresAtMS <= relayHostSafeInteger
}

const relayDirectConsentOfferCurrentScope = `EXISTS (SELECT 1 FROM main.relay_server_authority
	WHERE id=1 AND relay_id=? AND generation_id=?)`

func validRelayStoredConsentOfferID(id string) bool {
	return validHexID(id, 64) || strings.HasPrefix(id, relayDirectSiblingOfferPrefix) &&
		validHexID(strings.TrimPrefix(id, relayDirectSiblingOfferPrefix), 64) ||
		strings.HasPrefix(id, relayDirectRefreshOfferPrefix) && validHexID(strings.TrimPrefix(id, relayDirectRefreshOfferPrefix), 64) ||
		strings.HasPrefix(id, relayDirectReactivationOfferPrefix) && validHexID(strings.TrimPrefix(id, relayDirectReactivationOfferPrefix), 64) ||
		strings.HasPrefix(id, relayDirectAlternateOfferPrefix) && validHexID(strings.TrimPrefix(id, relayDirectAlternateOfferPrefix), 64) ||
		strings.HasPrefix(id, relayCandidateConsentOfferPrefix) && validHexID(strings.TrimPrefix(id, relayCandidateConsentOfferPrefix), 64)
}

func loadRelayDirectConsentOffer(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key relaypolicy.FriendRequestInboxKey) (relayDirectConsentOffer, error) {
	if !validHexID(key.RequesterID, 64) || !validHexID(key.RequestID, 64) {
		return relayDirectConsentOffer{}, errRelayDirectRouteDenied
	}
	return loadRelayStoredConsentOffer(ctx, tx, scope, key)
}

func loadRelayStoredConsentOffer(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key relaypolicy.FriendRequestInboxKey) (relayDirectConsentOffer, error) {
	return readRelayDirectConsentOffer(ctx, tx, scope, `requester_id=? AND request_id=?`, key.RequesterID, key.RequestID)
}

func loadRelayDirectConsentOfferByDigest(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	digest string) (relayDirectConsentOffer, error) {
	if !validHexID(digest, 64) {
		return relayDirectConsentOffer{}, errRelayDirectRouteDenied
	}
	return readRelayDirectConsentOffer(ctx, tx, scope, `terms_digest=?`, digest)
}

func readRelayDirectConsentOffer(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	selector string, values ...any) (relayDirectConsentOffer, error) {
	if tx == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) {
		return relayDirectConsentOffer{}, errRelayDirectRouteDenied
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentOfferTable)
	if err != nil {
		return relayDirectConsentOffer{}, err
	}
	if !present {
		return relayDirectConsentOffer{}, sql.ErrNoRows
	}
	var offer relayDirectConsentOffer
	terms := &offer.Terms
	route := &terms.route
	route.Scope = scope
	args := append([]any{scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID}, values...)
	err = tx.QueryRowContext(ctx, `SELECT requester_id,request_id,terms_digest,
		first_profile,first_device,first_grant,first_roster,second_profile,second_device,second_grant,second_roster,
		first_revision,second_revision,expires_at_ms,policy_expires_at_ms,challenge,challenge_expires_at_ms,fence
		FROM main.relay_direct_consent_offers WHERE relay_id=? AND generation_id=? AND `+
		relayDirectConsentOfferCurrentScope+` AND `+selector, args...).Scan(&offer.Key.RequesterID, &offer.Key.RequestID,
		&offer.Digest, &route.First.Device.ProfileID, &route.First.Device.DeviceID, &route.First.GrantID, &route.First.RosterHead,
		&route.Second.Device.ProfileID, &route.Second.Device.DeviceID, &route.Second.GrantID, &route.Second.RosterHead,
		&route.ExpectedRevisions[0], &route.ExpectedRevisions[1], &route.ExpiresAtMS, &route.PolicyExpiresAtMS,
		&terms.challenge, &terms.challengeExpires, &terms.fence)
	if err != nil {
		return relayDirectConsentOffer{}, err
	}
	if !offer.valid() {
		return relayDirectConsentOffer{}, errRelayServerAuthorityMismatch
	}
	return offer, nil
}

// The caller verifies the exact settled contact and computes the canonical
// policy-bound digest inside the authority mutation before storing the offer.
func storeRelayDirectConsentOffer(ctx context.Context, tx *sql.Tx, key relaypolicy.FriendRequestInboxKey,
	terms relayDirectConsentTerms, digest string, maxOffers int, now time.Time) (bool, error) {
	offer := relayDirectConsentOffer{Key: key, Terms: terms, Digest: digest}
	nowMS := now.UnixMilli()
	if tx == nil || !offer.valid() || nowMS <= 0 || maxOffers <= 0 || int64(maxOffers) > relayHostSafeInteger {
		return false, errRelayDirectRouteDenied
	}
	route := terms.route
	scope := route.Scope
	var current bool
	if err := tx.QueryRowContext(ctx, `SELECT `+relayDirectConsentOfferCurrentScope, scope.RelayID, scope.GenerationID).
		Scan(&current); err != nil {
		return false, err
	}
	if !current {
		return false, errRelayDirectRouteDenied
	}
	previous, err := loadRelayStoredConsentOffer(ctx, tx, scope, key)
	replacing := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if previous == offer {
		return false, nil
	}
	if terms.challengeExpires <= nowMS {
		return false, errRelayDirectRouteDenied
	}
	if replacing {
		old, oldRoute := previous.Terms, previous.Terms.route
		if strings.HasPrefix(key.RequestID, relayDirectSiblingOfferPrefix) || strings.HasPrefix(key.RequestID, relayCandidateConsentOfferPrefix) ||
			old.challengeExpires > nowMS || old.challenge == terms.challenge || previous.Digest == digest ||
			old.fence != terms.fence || oldRoute.First != route.First || oldRoute.Second != route.Second ||
			oldRoute.ExpectedRevisions != route.ExpectedRevisions {
			return false, errRelayDirectRouteDenied
		}
	}
	pair := terms.pair()
	if present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentOfferTable); err != nil {
		return false, err
	} else if present {
		var competing bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_direct_consent_offers
			WHERE relay_id=? AND generation_id=? AND first_profile=? AND first_device=? AND second_profile=? AND second_device=?
			  AND fence=? AND challenge_expires_at_ms>? AND (requester_id<>? OR request_id<>?))`,
			append(pair.key(), terms.fence, nowMS, key.RequesterID, key.RequestID)...).Scan(&competing)
		if err != nil {
			return false, err
		}
		if competing {
			return false, errRelayDirectRouteDenied
		}
	}
	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil {
		return false, err
	}
	if route.ExpectedRevisions != [2]int64{permissions[0].Revision, permissions[1].Revision} {
		return false, errRelayDirectRouteDenied
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable)
	if err != nil {
		return false, err
	}
	var record relayDirectConsentRecord
	if present {
		record, err = loadRelayDirectConsent(ctx, tx, pair)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	if record.fence != terms.fence || record.confirmations == 3 || record.confirmations != 0 &&
		(record.challengeEnds > nowMS || record.challenge == terms.challenge || replacing &&
			(record.digest != previous.Digest || record.challenge != previous.Terms.challenge ||
				record.challengeEnds != previous.Terms.challengeExpires)) {
		return false, errRelayDirectRouteDenied
	}
	var result sql.Result
	if replacing {
		result, err = tx.ExecContext(ctx, `UPDATE main.relay_direct_consent_offers SET terms_digest=?,expires_at_ms=?,
			policy_expires_at_ms=?,challenge=?,challenge_expires_at_ms=?
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?`, digest, route.ExpiresAtMS,
			route.PolicyExpiresAtMS, terms.challenge, terms.challengeExpires, scope.RelayID, scope.GenerationID,
			key.RequesterID, key.RequestID)
	} else {
		result, err = insertRelayDirectConsentOffer(ctx, tx, offer, maxOffers)
	}
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return false, errRelayDirectRouteDenied
	}
	return err == nil, err
}

func insertRelayDirectConsentOffer(ctx context.Context, tx *sql.Tx, offer relayDirectConsentOffer, maxOffers int) (sql.Result, error) {
	key, terms, digest := offer.Key, offer.Terms, offer.Digest
	route := terms.route
	scope := route.Scope
	if _, err := tx.ExecContext(ctx, relayDirectConsentOfferSchema); err != nil {
		return nil, err
	}
	return tx.ExecContext(ctx, `INSERT INTO main.relay_direct_consent_offers
			(relay_id,generation_id,requester_id,request_id,terms_digest,first_profile,first_device,first_grant,first_roster,
			 second_profile,second_device,second_grant,second_roster,first_revision,second_revision,expires_at_ms,
			 policy_expires_at_ms,challenge,challenge_expires_at_ms,fence)
			SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM main.relay_direct_consent_offers
			WHERE relay_id=? AND generation_id=? AND (request_id GLOB 'candidate:*')=?) < ?`,
		scope.RelayID, scope.GenerationID, key.RequesterID, key.RequestID,
		digest, route.First.Device.ProfileID, route.First.Device.DeviceID, route.First.GrantID, route.First.RosterHead,
		route.Second.Device.ProfileID, route.Second.Device.DeviceID, route.Second.GrantID, route.Second.RosterHead,
		route.ExpectedRevisions[0], route.ExpectedRevisions[1], route.ExpiresAtMS, route.PolicyExpiresAtMS,
		terms.challenge, terms.challengeExpires, terms.fence, scope.RelayID, scope.GenerationID,
		strings.HasPrefix(key.RequestID, relayCandidateConsentOfferPrefix), maxOffers)
}

// Unsettled offers reserve the missing rows for both directions and for the
// consent or revocation ledger. Count each exact pair once. The calculation
// has no clock input so the verified Host budget stays stable across reads.
func countRelayConsentOfferHeadroom(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope) (int64, error) {
	const sameScope = `p.relay_id=o.relay_id AND p.generation_id=o.generation_id`
	consent, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable)
	if err != nil {
		return 0, err
	}
	routes, err := relayStrictRouteTablePresent(ctx, tx, relayDirectRoutePermissionTable)
	if err != nil {
		return 0, err
	}
	missing := "1"
	if consent {
		missing = `(NOT EXISTS (SELECT 1 FROM main.relay_direct_route_consent p WHERE ` + sameScope + `
			AND p.first_profile=o.first_profile AND p.first_device=o.first_device
			AND p.second_profile=o.second_profile AND p.second_device=o.second_device))`
	}
	if routes {
		missing += ` + (NOT EXISTS (SELECT 1 FROM main.relay_direct_route_permissions p WHERE ` + sameScope + `
			AND p.sender_id=o.first_profile AND p.sender_device_id=o.first_device
			AND p.recipient_id=o.second_profile AND p.recipient_device_id=o.second_device))
			+ (NOT EXISTS (SELECT 1 FROM main.relay_direct_route_permissions p WHERE ` + sameScope + `
			AND p.sender_id=o.second_profile AND p.sender_device_id=o.second_device
			AND p.recipient_id=o.first_profile AND p.recipient_device_id=o.first_device))`
	} else {
		missing += " + 2"
	}
	var needed int64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(`+missing+`), 0) FROM (
		SELECT DISTINCT relay_id,generation_id,first_profile,first_device,second_profile,second_device
		FROM main.relay_direct_consent_offers WHERE relay_id=? AND generation_id=?) o`, scope.RelayID, scope.GenerationID).Scan(&needed)
	return needed, err
}
