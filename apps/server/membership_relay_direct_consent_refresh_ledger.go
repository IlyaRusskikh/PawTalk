package main

import (
	"context"
	"database/sql"

	"pawtalk/server/internal/relaypolicy"
)

const relayDirectConsentRefreshTable = "relay_direct_consent_refreshes"

const relayDirectConsentRefreshSchema = `CREATE TABLE IF NOT EXISTS main.relay_direct_consent_refreshes (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
	anchor_digest TEXT NOT NULL, terms_digest TEXT NOT NULL,
	confirmations INTEGER NOT NULL CHECK (confirmations BETWEEN 0 AND 3),
	CHECK (anchor_digest <> terms_digest),
	PRIMARY KEY (relay_id,generation_id,anchor_digest),
	UNIQUE (relay_id,generation_id,terms_digest)
) STRICT, WITHOUT ROWID`

type relayDirectConsentRefreshRecord struct {
	anchorDigest, digest string
	confirmations        int
}

func (record relayDirectConsentRefreshRecord) valid() bool {
	return record.anchorDigest != record.digest && validHexID(record.anchorDigest, 64) &&
		validHexID(record.digest, 64) && record.confirmations >= 0 && record.confirmations <= 3
}

func loadRelayDirectConsentRefresh(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	anchorDigest string) (relayDirectConsentRefreshRecord, error) {
	var record relayDirectConsentRefreshRecord
	if tx == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) || !validHexID(anchorDigest, 64) {
		return record, errRelayDirectRouteDenied
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentRefreshTable)
	if err != nil {
		return record, err
	}
	if !present {
		return record, sql.ErrNoRows
	}
	record.anchorDigest = anchorDigest
	err = tx.QueryRowContext(ctx, `SELECT terms_digest,confirmations FROM main.relay_direct_consent_refreshes
		WHERE relay_id=? AND generation_id=? AND anchor_digest=? AND `+relayDirectConsentOfferCurrentScope,
		scope.RelayID, scope.GenerationID, anchorDigest, scope.RelayID, scope.GenerationID).Scan(&record.digest, &record.confirmations)
	if err != nil {
		return relayDirectConsentRefreshRecord{}, err
	}
	if !record.valid() {
		return relayDirectConsentRefreshRecord{}, errRelayServerAuthorityMismatch
	}
	return record, nil
}

// The authority mutation verifies the legal successor and confirmation
// transition. This writer preserves the original anchor across updates.
func saveRelayDirectConsentRefresh(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	record relayDirectConsentRefreshRecord, maxRows int) error {
	if tx == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		!record.valid() || maxRows <= 0 || int64(maxRows) > relayHostSafeInteger {
		return errRelayDirectRouteDenied
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentRefreshTable)
	if err != nil {
		return err
	}
	if !present {
		if _, err := tx.ExecContext(ctx, relayDirectConsentRefreshSchema); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_direct_consent_refreshes
		(relay_id,generation_id,anchor_digest,terms_digest,confirmations)
		SELECT ?,?,?,?,? WHERE `+relayDirectConsentOfferCurrentScope+` AND (
			EXISTS (SELECT 1 FROM main.relay_direct_consent_refreshes WHERE relay_id=? AND generation_id=? AND anchor_digest=?)
			OR (SELECT count(*) FROM main.relay_direct_consent_refreshes WHERE relay_id=? AND generation_id=?) < ?)
		ON CONFLICT (relay_id,generation_id,anchor_digest) DO UPDATE
		SET terms_digest=excluded.terms_digest, confirmations=excluded.confirmations`,
		scope.RelayID, scope.GenerationID, record.anchorDigest, record.digest, record.confirmations,
		scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID, record.anchorDigest,
		scope.RelayID, scope.GenerationID, maxRows)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return errRelayDirectRouteDenied
	}
	return err
}
