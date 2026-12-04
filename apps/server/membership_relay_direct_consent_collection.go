package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relaySiblingConsentCollectionTable = "relay_sibling_consent_collections"
const relaySiblingConsentCollectionSchema = `CREATE TABLE IF NOT EXISTS main.relay_sibling_consent_collections (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
	target_profile TEXT NOT NULL, target_device TEXT NOT NULL, expires_at_ms INTEGER NOT NULL, body TEXT NOT NULL,
	PRIMARY KEY (relay_id,generation_id,attempt_id)
) STRICT, WITHOUT ROWID`

// Ten exact-device items, including server-generated tickets, fit the current
// mailbox control frame. Every row counts against the sealed authority budget.
const relaySiblingCollectionMaximum = 10

type relaySiblingConsentHTTPPolicy struct {
	maxCollections int
	collectionTTL  time.Duration
}

type relaySiblingCollection struct {
	AttemptID, Ticket, AnchorDigest, ReplacesDigest string
	Retained                                        relayDirectRoutePairParticipant
	Sibling                                         relayDirectRoutePairDevice
	SiblingRoster, OfferDigest                      string
	ExpiresAtMS                                     int64
	Alternate                                       bool      `json:",omitempty"`
	TemporaryWitnesses                              *[3]int64 `json:",omitempty"`
}

func (row relaySiblingCollection) valid() bool {
	if row.TemporaryWitnesses != nil {
		for _, revision := range row.TemporaryWitnesses {
			if revision <= 0 || revision > relayHostSafeInteger {
				return false
			}
		}
	}
	return validHexID(row.AttemptID, 64) && validHexID(row.Ticket, 64) && validHexID(row.AnchorDigest, 64) &&
		(row.ReplacesDigest == "" || validHexID(row.ReplacesDigest, 64)) &&
		(!row.Alternate || row.ReplacesDigest == "") &&
		validHexID(row.Retained.Device.ProfileID, 64) && validHexID(row.Retained.Device.DeviceID, 64) &&
		validHexID(row.Retained.RosterHead, 64) && len(row.Retained.GrantID) > 0 && len(row.Retained.GrantID) <= 128 &&
		validHexID(row.Sibling.ProfileID, 64) && validHexID(row.Sibling.DeviceID, 64) &&
		row.Sibling.ProfileID != row.Retained.Device.ProfileID && validHexID(row.SiblingRoster, 64) &&
		(row.OfferDigest == "" || validHexID(row.OfferDigest, 64)) && row.ExpiresAtMS > 0 &&
		row.ExpiresAtMS <= relayHostSafeInteger
}

func sameSiblingCollection(left, right relaySiblingCollection) bool {
	match := sameSiblingWitnesses(left.TemporaryWitnesses, right.TemporaryWitnesses)
	left.TemporaryWitnesses, right.TemporaryWitnesses = nil, nil
	return match && left == right
}

func decodeRelaySiblingCollection(scanner interface{ Scan(...any) error }) (relaySiblingCollection, error) {
	var row relaySiblingCollection
	var attempt, profile, device, raw string
	var expires int64
	if err := scanner.Scan(&attempt, &profile, &device, &expires, &raw); err != nil {
		return row, err
	}
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &row) != nil || !row.valid() ||
		attempt != row.AttemptID || profile != row.Sibling.ProfileID || device != row.Sibling.DeviceID || expires != row.ExpiresAtMS {
		return relaySiblingCollection{}, errRelayServerAuthorityMismatch
	}
	body, err := json.Marshal(row)
	if err != nil || string(body) != raw {
		return relaySiblingCollection{}, errRelayServerAuthorityMismatch
	}
	return row, nil
}

const relaySiblingCollectionColumns = "attempt_id,target_profile,target_device,expires_at_ms,body"

func loadRelaySiblingCollection(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, attempt string) (relaySiblingCollection, error) {
	present, err := relayStrictRouteTablePresent(ctx, tx, relaySiblingConsentCollectionTable)
	if err != nil {
		return relaySiblingCollection{}, err
	}
	if !present {
		return relaySiblingCollection{}, sql.ErrNoRows
	}
	return decodeRelaySiblingCollection(tx.QueryRowContext(ctx, `SELECT `+relaySiblingCollectionColumns+`
		FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=? AND attempt_id=?`,
		scope.RelayID, scope.GenerationID, attempt))
}

func insertRelaySiblingCollection(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	row relaySiblingCollection, now time.Time, limit int,
) error {
	if !row.valid() || row.OfferDigest != "" || row.ExpiresAtMS <= now.UnixMilli() {
		return errRelayDirectRouteDenied
	}
	if _, err := tx.ExecContext(ctx, relaySiblingConsentCollectionSchema); err != nil {
		return err
	}
	if err := pruneExpiredRelaySiblingCollections(ctx, tx, scope, now, row.TemporaryWitnesses != nil); err != nil {
		return err
	}
	body, err := json.Marshal(row)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_sibling_consent_collections (relay_id,generation_id,`+
		relaySiblingCollectionColumns+`) SELECT ?,?,?,?,?,?,? WHERE
		(SELECT count(*) FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=? AND expires_at_ms>?)<?
		AND NOT EXISTS (SELECT 1 FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=?
		  AND target_profile=? AND target_device=? AND json_extract(body,'$.Retained.Device.ProfileID')=?
		  AND json_extract(body,'$.Retained.Device.DeviceID')=? AND json_extract(body,'$.OfferDigest')='')`,
		scope.RelayID, scope.GenerationID, row.AttemptID, row.Sibling.ProfileID, row.Sibling.DeviceID, row.ExpiresAtMS, string(body),
		scope.RelayID, scope.GenerationID, now.UnixMilli(), limit, scope.RelayID, scope.GenerationID, row.Sibling.ProfileID,
		row.Sibling.DeviceID, row.Retained.Device.ProfileID, row.Retained.Device.DeviceID)
	return relaySiblingCollectionWrite(result, err)
}

func pruneExpiredRelaySiblingCollections(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time, temporary bool) error {
	query := `DELETE FROM main.relay_sibling_consent_collections AS collection
		WHERE collection.relay_id=? AND collection.generation_id=? AND collection.expires_at_ms<=?`
	if temporary {
		present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable)
		if err != nil {
			return err
		}
		if present {
			// The current completed consent bounds historical evidence to one
			// row per device pair. Keeping evidence does not extend its ticket.
			query += ` AND NOT (json_type(collection.body,'$.TemporaryWitnesses') IS 'array' AND EXISTS (
				SELECT 1 FROM main.relay_direct_route_consent AS consent
				WHERE consent.relay_id=collection.relay_id AND consent.generation_id=collection.generation_id
				  AND consent.confirmations=3 AND consent.revocation_digest=''
				  AND consent.terms_digest=json_extract(collection.body,'$.OfferDigest')
				  AND ((consent.first_profile=collection.target_profile AND consent.first_device=collection.target_device
				        AND consent.second_profile=json_extract(collection.body,'$.Retained.Device.ProfileID')
				        AND consent.second_device=json_extract(collection.body,'$.Retained.Device.DeviceID'))
				    OR (consent.second_profile=collection.target_profile AND consent.second_device=collection.target_device
				        AND consent.first_profile=json_extract(collection.body,'$.Retained.Device.ProfileID')
				        AND consent.first_device=json_extract(collection.body,'$.Retained.Device.DeviceID')))
			))`
		}
	}
	_, err := tx.ExecContext(ctx, query, scope.RelayID, scope.GenerationID, now.UnixMilli())
	return err
}

func checkPendingSiblingCollection(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
	row relaySiblingCollection,
) error {
	first, second := row.Retained.Device, row.Sibling
	if first.ProfileID > second.ProfileID {
		first, second = second, first
	}
	pair := relayDirectConsentPair{scope, first, second}
	record, err := readOptionalRelayDirectConsent(ctx, tx, pair)
	if err != nil || record.fence != 0 || record.revocation != "" {
		return errRelayDirectRouteDenied
	}
	if row.ReplacesDigest == "" {
		if record != (relayDirectConsentRecord{}) {
			return errRelayDirectRouteDenied
		}
	} else {
		if record.digest != row.ReplacesDigest || record.challengeEnds > now.UnixMilli() ||
			(record.confirmations != 1 && record.confirmations != 2) {
			return errRelayDirectRouteDenied
		}
		previous, err := loadRelayDirectConsentOfferByDigest(ctx, tx, scope, row.ReplacesDigest)
		if err != nil || !strings.HasPrefix(previous.Key.RequestID, relayDirectSiblingOfferPrefix) ||
			previous.Terms.pair() != pair || previous.Terms.fence != 0 ||
			previous.Terms.challenge != record.challenge || previous.Terms.challengeExpires != record.challengeEnds {
			return errRelayDirectRouteDenied
		}
		left, right := previous.Terms.route.First, previous.Terms.route.Second
		if left != row.Retained {
			left, right = right, left
		}
		if left != row.Retained || right.Device != row.Sibling || right.RosterHead != row.SiblingRoster {
			return errRelayDirectRouteDenied
		}
	}
	permissions, err := loadDirectRoutePair(ctx, tx, scope, directRoutePairAddresses(first, second))
	if err != nil || permissions[0].Revision != 0 || permissions[1].Revision != 0 {
		return errRelayDirectRouteDenied
	}
	return nil
}

func settleRelaySiblingCollection(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	row relaySiblingCollection, offer relayDirectConsentOffer,
) error {
	row.OfferDigest, row.ExpiresAtMS = offer.Digest, offer.Terms.route.ExpiresAtMS
	if !row.valid() {
		return errRelayDirectRouteDenied
	}
	body, err := json.Marshal(row)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_sibling_consent_collections SET expires_at_ms=?,body=?
		WHERE relay_id=? AND generation_id=? AND attempt_id=?`,
		row.ExpiresAtMS, string(body), scope.RelayID, scope.GenerationID, row.AttemptID)
	return relaySiblingCollectionWrite(result, err)
}

func relaySiblingCollectionWrite(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return errors.Join(errRelayDirectRouteDenied, err)
	}
	return nil
}
