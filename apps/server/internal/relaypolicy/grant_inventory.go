package relaypolicy

import (
	"context"
	"database/sql"
)

// GrantInventoryKey orders distinct lineages for an exact Relay. Independent
// grants for a single profile remain separate entries on the same ordering.
type GrantInventoryKey struct {
	ProfileID string `json:"profileId"`
	GrantID   string `json:"grantId"`
}

type GrantInventoryEntry struct {
	GrantInventoryKey
	Source    GrantSource `json:"source"`
	IssuedMS  int64       `json:"issuedAtMs"`
	ExpiresMS int64       `json:"expiresAtMs"`
}

// ReadGrantInventory reads the existing live-grant projection, including the
// exact parent and membership conditions, without consulting other profiles'
// payload, credentials, or Community role details. The first deadline limits
// how long a continuation may use this fixed observation time.
func ReadGrantInventory(ctx context.Context, tx *sql.Tx, atMS int64, after GrantInventoryKey,
	limit int) ([]GrantInventoryEntry, int64, error) {
	if tx == nil || atMS <= 0 || limit <= 0 || after != (GrantInventoryKey{}) &&
		(!validGrantID(after.ProfileID) || !validGrantID(after.GrantID)) {
		return nil, 0, ErrInvalidGrant
	}
	rows, err := tx.QueryContext(ctx, activeGrants+`
		SELECT g.profile_id,g.grant_id,g.source,g.issued_at_ms,g.expires_at_ms,
			(SELECT MIN(expires_at_ms) FROM active_grants)
		FROM active_grants g WHERE (g.profile_id,g.grant_id)>(:profile,:grant)
		ORDER BY g.profile_id,g.grant_id LIMIT :limit`,
		sql.Named("now_ms", atMS), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("profile", after.ProfileID), sql.Named("grant", after.GrantID), sql.Named("limit", limit))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	entries := make([]GrantInventoryEntry, 0, limit)
	var firstExpiry int64
	for rows.Next() {
		var entry GrantInventoryEntry
		if err := rows.Scan(&entry.ProfileID, &entry.GrantID, &entry.Source, &entry.IssuedMS, &entry.ExpiresMS, &firstExpiry); err != nil {
			return nil, 0, err
		}
		if !validGrantID(entry.ProfileID) || !validGrantID(entry.GrantID) ||
			entry.Source < OperatorGrant || entry.Source > DelegatedGrant || entry.IssuedMS <= 0 || entry.IssuedMS > atMS ||
			firstExpiry <= atMS || firstExpiry > entry.ExpiresMS {
			return nil, 0, ErrInvalidGrant
		}
		entries = append(entries, entry)
	}
	return entries, firstExpiry, rows.Err()
}
