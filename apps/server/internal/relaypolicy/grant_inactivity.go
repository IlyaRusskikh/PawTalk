package relaypolicy

import (
	"context"
	"database/sql"
)

// CheckNewGrantWork runs only for a new allocation in the caller's writer
// snapshot, after exact authenticated retries have been resolved.
type CheckNewGrantWork func(senderGrantID, recipientGrantID string) error

type GrantLineageActivity struct {
	GrantID, ProfileID string
	IssuedMS           int64
	LatestMS           int64
}

// ReadGrantLineageActivity uses the same bounded live lineage as exact grant
// authorization. Another live basis for the same profile cannot substitute.
func ReadGrantLineageActivity(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	nowMS int64, grantID string) ([]GrantLineageActivity, error) {
	if tx == nil || !scope.valid() || nowMS <= 0 || !validGrantID(grantID) {
		return nil, ErrInvalidGrant
	}
	rows, err := tx.QueryContext(ctx, grantLineageStart+`g.grant_id=:grant`+grantLineageEnd+`
		SELECT a.grant_id,a.profile_id,a.issued_at_ms,
			max(coalesce(t.connected_ms,0),coalesce(t.sent_ms,0),coalesce(t.received_ms,0))
		FROM ancestors a JOIN valid_bases b ON a.base_grant_id=b.base_grant_id
		LEFT JOIN main.relay_grant_activity t ON t.relay_id=:relay_id
			AND t.generation_id=:generation_id AND t.grant_id=a.grant_id`,
		sql.Named("now_ms", nowMS), sql.Named("max_depth", MaxGrantDelegationDepth), sql.Named("grant", grantID),
		sql.Named("relay_id", scope.RelayID), sql.Named("generation_id", scope.GenerationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lineage []GrantLineageActivity
	for rows.Next() {
		var activity GrantLineageActivity
		if err := rows.Scan(&activity.GrantID, &activity.ProfileID, &activity.IssuedMS, &activity.LatestMS); err != nil {
			return nil, err
		}
		lineage = append(lineage, activity)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(lineage) == 0 {
		return nil, ErrGrantNotFound
	}
	return lineage, nil
}
