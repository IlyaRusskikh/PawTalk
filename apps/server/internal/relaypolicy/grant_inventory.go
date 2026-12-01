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

// ReadGrantedProfileActivity reads the most recent committed observation
// among a profile's currently authorized grant lineages. Zero means no
// activity was measured. A retired or unknown profile returns the same error.
func ReadGrantedProfileActivity(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, atMS int64,
	profileID string, withActivity bool) (int64, error) {
	if tx == nil || !scope.valid() || atMS <= 0 || !validGrantID(profileID) {
		return 0, ErrInvalidGrant
	}
	args := []any{sql.Named("now_ms", atMS), sql.Named("max_depth", MaxGrantDelegationDepth), sql.Named("profile", profileID)}
	query := `SELECT COUNT(*), 0 FROM active_grants g WHERE g.profile_id=:profile`
	if withActivity {
		query = `SELECT COUNT(*), COALESCE(MAX(MAX(a.connected_ms,a.sent_ms,a.received_ms)),0)
			FROM active_grants g LEFT JOIN main.relay_grant_activity a ON a.relay_id=:relay_id
			AND a.generation_id=:generation_id AND a.grant_id=g.grant_id WHERE g.profile_id=:profile`
		args = append(args, sql.Named("relay_id", scope.RelayID), sql.Named("generation_id", scope.GenerationID))
	}
	var grants, latest int64
	if err := tx.QueryRowContext(ctx, activeGrants+"\n"+query, args...).Scan(&grants, &latest); err != nil {
		return 0, err
	}
	if grants == 0 {
		return 0, ErrGrantNotFound
	}
	if latest < 0 || latest > atMS {
		return 0, ErrInvalidGrant
	}
	return latest, nil
}
