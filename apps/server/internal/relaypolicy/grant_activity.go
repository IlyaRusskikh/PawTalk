package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const GrantActivityTable = "relay_grant_activity"
const DefaultGrantInactivity = 90 * 24 * time.Hour

// GrantActivity belongs to one exact issued basis. It stores only the most
// recent observations made by that grant's own authenticated participant.
type GrantActivity struct {
	ConnectedMS int64
	SentMS      int64
	ReceivedMS  int64
}

func (activity GrantActivity) LatestMS() int64 {
	return max(activity.ConnectedMS, activity.SentMS, activity.ReceivedMS)
}

func EnsureGrantActivitySchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_grant_activity (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		grant_id TEXT NOT NULL REFERENCES relay_admission_grants(grant_id),
		connected_ms INTEGER NOT NULL CHECK(connected_ms >= 0),
		sent_ms INTEGER NOT NULL CHECK(sent_ms >= 0),
		received_ms INTEGER NOT NULL CHECK(received_ms >= 0),
		CHECK (connected_ms > 0 OR sent_ms > 0 OR received_ms > 0),
		PRIMARY KEY(relay_id, generation_id, grant_id)
	) STRICT, WITHOUT ROWID`)
	return err
}

// StoreGrantActivity is called inside the verified Host authority transition.
// Admission and the original hard expiry do not depend on these observations.
func StoreGrantActivity(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	profileID, grantID string, activity GrantActivity) (bool, error) {
	nowMS := now.UnixMilli()
	if tx == nil || !scope.valid() || activity.ConnectedMS < 0 || activity.SentMS < 0 || activity.ReceivedMS < 0 ||
		activity.LatestMS() <= 0 || activity.LatestMS() > nowMS {
		return false, ErrInvalidGrant
	}
	if _, err := ActiveGrantExpiry(ctx, tx, nowMS, profileID, grantID); err != nil {
		if errors.Is(err, ErrGrantNotFound) {
			return false, nil
		}
		return false, err
	}
	var issuedMS int64
	if err := tx.QueryRowContext(ctx, `SELECT issued_at_ms FROM main.relay_admission_grants WHERE grant_id=?`, grantID).Scan(&issuedMS); err != nil {
		return false, err
	}
	for _, observed := range []int64{activity.ConnectedMS, activity.SentMS, activity.ReceivedMS} {
		if observed != 0 && observed < issuedMS {
			return false, ErrInvalidGrant
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_grant_activity
		(relay_id,generation_id,grant_id,connected_ms,sent_ms,received_ms) VALUES(?,?,?,?,?,?)
		ON CONFLICT(relay_id,generation_id,grant_id) DO UPDATE SET
			connected_ms = max(connected_ms,excluded.connected_ms),
			sent_ms = max(sent_ms,excluded.sent_ms), received_ms = max(received_ms,excluded.received_ms)
		WHERE connected_ms < excluded.connected_ms OR sent_ms < excluded.sent_ms OR received_ms < excluded.received_ms`,
		scope.RelayID, scope.GenerationID, grantID, activity.ConnectedMS, activity.SentMS, activity.ReceivedMS)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

type InactiveGrantCandidate struct {
	GrantID, ProfileID string
	Source             GrantSource
	IssuedMS           int64
	ExpiresMS          int64
	Activity           GrantActivity
}

// ReadInactiveGrantCandidates is an advisory projection of an exact verified
// snapshot. Coverage is supplied by its caller. This does not revoke grants,
// extend a grant, or establish that a runtime's observations were complete.
func ReadInactiveGrantCandidates(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now, coverageSince time.Time,
	idle time.Duration, limit int) ([]InactiveGrantCandidate, error) {
	if idle == 0 {
		idle = DefaultGrantInactivity
	}
	if tx == nil || !scope.valid() || now.UnixMilli() <= 0 || coverageSince.UnixMilli() <= 0 || coverageSince.After(now) ||
		idle < time.Millisecond || limit <= 0 {
		return nil, ErrInvalidGrant
	}
	rows, err := tx.QueryContext(ctx, activeGrants+`
		SELECT g.grant_id, g.profile_id, g.source, g.issued_at_ms, g.expires_at_ms,
			coalesce(a.connected_ms,0), coalesce(a.sent_ms,0), coalesce(a.received_ms,0)
		FROM active_grants g LEFT JOIN main.relay_grant_activity a ON a.relay_id=:relay_id
			AND a.generation_id=:generation_id AND a.grant_id=g.grant_id
		WHERE max(:coverage_since, g.issued_at_ms, coalesce(a.connected_ms,0), coalesce(a.sent_ms,0),
			coalesce(a.received_ms,0)) <= :cutoff
		ORDER BY g.grant_id LIMIT :limit`,
		sql.Named("now_ms", now.UnixMilli()), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("relay_id", scope.RelayID), sql.Named("generation_id", scope.GenerationID),
		sql.Named("coverage_since", coverageSince.UnixMilli()), sql.Named("cutoff", now.Add(-idle).UnixMilli()), sql.Named("limit", limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var candidates []InactiveGrantCandidate
	for rows.Next() {
		var candidate InactiveGrantCandidate
		if err := rows.Scan(&candidate.GrantID, &candidate.ProfileID, &candidate.Source, &candidate.IssuedMS, &candidate.ExpiresMS,
			&candidate.Activity.ConnectedMS, &candidate.Activity.SentMS, &candidate.Activity.ReceivedMS); err != nil {
			return nil, err
		}
		candidates = append(candidates, candidate)
	}
	return candidates, rows.Err()
}
