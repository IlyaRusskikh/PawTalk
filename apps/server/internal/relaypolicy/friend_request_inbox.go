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

// ListPublishedFriendRequests lists only legacy unaddressed publications.
func ListPublishedFriendRequests(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	profileID, grantID string, after FriendRequestInboxKey) ([]FriendRequestInboxItem, *FriendRequestInboxKey, error) {
	return listPublishedFriendRequests(ctx, tx, scope, now, profileID, "", grantID, after)
}

// ListPublishedFriendRequestsForDevice seeks a bounded page for the exact
// device and backing grant. Broker bytes and handoff authority are checked
// separately during fetch.
func ListPublishedFriendRequestsForDevice(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	profileID, deviceID, grantID string, after FriendRequestInboxKey) ([]FriendRequestInboxItem, *FriendRequestInboxKey, error) {
	if !validFriendRequestDeviceID(deviceID) {
		return nil, nil, ErrFriendRequestDeliveryDenied
	}
	return listPublishedFriendRequests(ctx, tx, scope, now, profileID, deviceID, grantID, after)
}

func listPublishedFriendRequests(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	profileID, deviceID, grantID string, after FriendRequestInboxKey) ([]FriendRequestInboxItem, *FriendRequestInboxKey, error) {
	if tx == nil || !scope.valid() || (after != (FriendRequestInboxKey{}) &&
		(!validGrantID(after.RequesterID) || !validGrantID(after.RequestID))) {
		return nil, nil, ErrFriendRequestDeliveryDenied
	}
	if _, err := ActiveGrantExpiry(ctx, tx, now.UnixMilli(), profileID, grantID); err != nil {
		return nil, nil, err
	}
	keys, err := friendRequestInboxKeys(ctx, tx, scope, now.UnixMilli(), profileID, deviceID, grantID, after)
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
		if row.settlement.terminal() || row.sequence <= 0 || row.grantID != grantID || row.address.RecipientDeviceID != deviceID {
			return nil, nil, ErrFriendRequestJournal
		}
		items = append(items, FriendRequestInboxItem{FriendRequestInboxKey: key, ExpiresAtMS: row.expiresMS})
	}
	return items, next, nil
}

func friendRequestInboxKeys(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, nowMS int64,
	profileID, deviceID, grantID string, after FriendRequestInboxKey) ([]FriendRequestInboxKey, error) {
	present, err := friendRequestAddressTablePresent(ctx, tx)
	if err != nil {
		return nil, err
	}
	from := `main.relay_friend_request_reservations AS r INDEXED BY relay_friend_request_recipient`
	keySource := "r"
	var addressFilter string
	args := []any{
		sql.Named("relay", scope.RelayID), sql.Named("generation", scope.GenerationID), sql.Named("profile", profileID),
		sql.Named("grant", grantID), sql.Named("now", nowMS), sql.Named("after_requester", after.RequesterID),
		sql.Named("after_request", after.RequestID), sql.Named("limit", FriendRequestInboxPageLimit+1),
	}
	if deviceID != "" {
		if !present {
			return nil, ErrFriendRequestJournal
		}
		from = `main.relay_friend_request_addresses AS a INDEXED BY relay_friend_request_device_recipient
			JOIN main.relay_friend_request_reservations AS r USING (relay_id, generation_id, requester_id, request_id)`
		keySource = "a"
		addressFilter = ` AND a.recipient_device_id=:device AND a.recipient_id=r.recipient_id`
		if settlements, err := friendRequestTrackingTablePresent(ctx, tx, FriendRequestSettlementTable); err != nil {
			return nil, err
		} else if settlements {
			addressFilter += ` AND NOT EXISTS (
				SELECT 1 FROM main.relay_friend_request_settlements AS s
				WHERE s.relay_id=a.relay_id AND s.generation_id=a.generation_id
				  AND s.requester_id=a.requester_id AND s.request_id=a.request_id
			)`
		}
		args = append(args, sql.Named("device", deviceID))
	} else if present {
		addressFilter = ` AND NOT EXISTS (
			SELECT 1 FROM main.relay_friend_request_addresses AS a
			WHERE a.relay_id=r.relay_id AND a.generation_id=r.generation_id
			  AND a.requester_id=r.requester_id AND a.request_id=r.request_id
		)`
	}
	query := `
		SELECT ` + keySource + `.requester_id, ` + keySource + `.request_id
		  FROM ` + from + `
		  JOIN main.relay_friend_code_uses AS u USING (relay_id, generation_id, requester_id, request_id)
		  JOIN main.relay_friend_codes AS c
		    ON c.relay_id = u.relay_id AND c.generation_id = u.generation_id
		   AND c.code_id = u.code_id AND c.recipient_id = r.recipient_id
		  JOIN main.relay_friend_request_publications AS p USING (relay_id, generation_id, requester_id, request_id)
		 WHERE ` + keySource + `.relay_id=:relay AND ` + keySource + `.generation_id=:generation
		   AND ` + keySource + `.recipient_id=:profile AND c.issuer_grant_id=:grant
		   AND p.broker_sequence > 0 AND u.expires_at_ms>:now` + addressFilter + `
		   AND (` + keySource + `.requester_id, ` + keySource + `.request_id) > (:after_requester, :after_request)
		 ORDER BY ` + keySource + `.requester_id, ` + keySource + `.request_id
		 LIMIT :limit`
	rows, err := tx.QueryContext(ctx, query, args...)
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
