package relaypolicy

import (
	"context"
	"database/sql"
	"time"
)

const FriendRequestInboxPageLimit = 16

type FriendRequestInboxKey struct {
	RequesterID string
	RequestID   string
}

type FriendRequestInboxItem struct {
	FriendRequestInboxKey
	ExpiresAtMS int64
}

// ListPublishedFriendRequests seeks a bounded page for the exact backing grant.
// Publication here describes committed metadata, with broker bytes
// and actual handoff authority checked separately during fetch.
func ListPublishedFriendRequests(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	profileID, grantID string, after FriendRequestInboxKey) ([]FriendRequestInboxItem, *FriendRequestInboxKey, error) {
	if tx == nil || !scope.valid() || (after != (FriendRequestInboxKey{}) &&
		(!validGrantID(after.RequesterID) || !validGrantID(after.RequestID))) {
		return nil, nil, ErrFriendRequestDeliveryDenied
	}
	if _, err := ActiveGrantExpiry(ctx, tx, now.UnixMilli(), profileID, grantID); err != nil {
		return nil, nil, err
	}
	keys, err := friendRequestInboxKeys(ctx, tx, scope, now.UnixMilli(), profileID, grantID, after)
	if err != nil {
		return nil, nil, err
	}
	var next *FriendRequestInboxKey
	if len(keys) > FriendRequestInboxPageLimit {
		keys = keys[:FriendRequestInboxPageLimit]
		next = &keys[len(keys)-1]
	}
	items := make([]FriendRequestInboxItem, 0, len(keys))
	for _, key := range keys {
		row, err := readFriendRequestPublication(ctx, tx, scope, now.UnixMilli(), key.RequesterID, key.RequestID, profileID)
		if err != nil {
			return nil, nil, err
		}
		if row.sequence <= 0 || row.grantID != grantID {
			return nil, nil, ErrFriendRequestJournal
		}
		items = append(items, FriendRequestInboxItem{FriendRequestInboxKey: key, ExpiresAtMS: row.expiresMS})
	}
	return items, next, nil
}

func friendRequestInboxKeys(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, nowMS int64,
	profileID, grantID string, after FriendRequestInboxKey) ([]FriendRequestInboxKey, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT r.requester_id, r.request_id
		  FROM main.relay_friend_request_reservations AS r INDEXED BY relay_friend_request_recipient
		  JOIN main.relay_friend_code_uses AS u USING (relay_id, generation_id, requester_id, request_id)
		  JOIN main.relay_friend_codes AS c
		    ON c.relay_id = u.relay_id AND c.generation_id = u.generation_id
		   AND c.code_id = u.code_id AND c.recipient_id = r.recipient_id
		  JOIN main.relay_friend_request_publications AS p USING (relay_id, generation_id, requester_id, request_id)
		 WHERE r.relay_id = ? AND r.generation_id = ? AND r.recipient_id = ? AND c.issuer_grant_id = ?
		   AND p.broker_sequence > 0 AND u.expires_at_ms > ?
		   AND (r.requester_id, r.request_id) > (?, ?)
		 ORDER BY r.requester_id, r.request_id
		 LIMIT ?`, scope.RelayID, scope.GenerationID, profileID, grantID,
		nowMS, after.RequesterID, after.RequestID, FriendRequestInboxPageLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]FriendRequestInboxKey, 0, FriendRequestInboxPageLimit+1)
	for rows.Next() {
		var key FriendRequestInboxKey
		if err := rows.Scan(&key.RequesterID, &key.RequestID); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}
