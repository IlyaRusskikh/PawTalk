package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"
)

// VerifyFirstContactBrokerCheckpoint matches every original and response
// reservation against the frozen broker. The caller adds the result to the
// device mailbox count and compares it to the stream's total record count.
func VerifyFirstContactBrokerCheckpoint(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, budget FirstContactBrokerBudget,
	lookup func(context.Context, string) (*BrokerFriendRequest, bool, error)) (uint64, error) {
	pinned, err := InspectFirstContactBrokerBudget(ctx, tx, scope, budget)
	if err != nil {
		return 0, err
	}
	if !pinned || lookup == nil {
		return 0, ErrFriendRequestJournal
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT r.requester_id,r.request_id,r.ciphertext_bytes,u.ciphertext_digest,u.expires_at_ms,
		       COALESCE(p.broker_sequence,0),COALESCE(s.acknowledged,0),COALESCE(s.released,0),
		       COALESCE(f.ciphertext_bytes,0),f.ciphertext_digest,COALESCE(f.expires_at_ms,0),
		       COALESCE(f.broker_sequence,0),COALESCE(f.acknowledged,0),COALESCE(f.released,0)
		  FROM main.relay_friend_request_reservations AS r
		  LEFT JOIN main.relay_friend_code_uses AS u USING (relay_id,generation_id,requester_id,request_id)
		  LEFT JOIN main.relay_friend_request_publications AS p USING (relay_id,generation_id,requester_id,request_id)
		  LEFT JOIN main.relay_friend_request_settlements AS s USING (relay_id,generation_id,requester_id,request_id)
		  LEFT JOIN main.relay_friend_resolutions AS f USING (relay_id,generation_id,requester_id,request_id)
		 WHERE r.relay_id=? AND r.generation_id=?`, scope.RelayID, scope.GenerationID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count uint64
	for rows.Next() {
		var key FriendRequestInboxKey
		var request, resolution firstContactCheckpointRecord
		if err := rows.Scan(&key.RequesterID, &key.RequestID,
			&request.bytes, &request.digest, &request.expires, &request.sequence, &request.acked, &request.released,
			&resolution.bytes, &resolution.digest, &resolution.expires, &resolution.sequence, &resolution.acked, &resolution.released); err != nil {
			return 0, err
		}
		if !validFriendResolutionBrokerScope(scope, key) {
			return 0, ErrFriendRequestJournal
		}
		matched, err := matchFirstContactCheckpointRecord(ctx, friendRequestBrokerKey(scope, key.RequesterID, key.RequestID),
			request, budget.MaxEnvelopeBytes, lookup)
		if err != nil {
			return 0, err
		}
		count += matched
		if resolution.bytes != 0 {
			if !budget.Resolutions || !request.acked || resolution.expires > request.expires {
				return 0, ErrFriendRequestJournal
			}
			matched, err := matchFirstContactCheckpointRecord(ctx, friendResolutionBrokerKey(scope, key),
				resolution, budget.MaxEnvelopeBytes, lookup)
			if err != nil {
				return 0, err
			}
			count += matched
		}
	}
	return count, rows.Err()
}

type firstContactCheckpointRecord struct {
	bytes, expires, sequence int64
	digest                   []byte
	acked, released          bool
}

func matchFirstContactCheckpointRecord(ctx context.Context, key string, expected firstContactCheckpointRecord, maxEnvelope int64,
	lookup func(context.Context, string) (*BrokerFriendRequest, bool, error)) (uint64, error) {
	if expected.bytes <= 0 || expected.bytes > maxEnvelope || expected.expires <= 0 || expected.sequence < 0 ||
		len(expected.digest) != sha256.Size || (expected.acked && expected.sequence == 0) {
		return 0, ErrFriendRequestJournal
	}
	record, terminal, err := lookup(ctx, key)
	if err != nil {
		return 0, err
	}
	if expected.sequence == 0 && !expected.released {
		if record != nil || terminal {
			return 0, ErrFriendRequestJournal
		}
		return 0, nil
	}
	if record == nil || terminal != expected.released || record.CiphertextBytes != expected.bytes ||
		!record.ExpiresAt.Equal(time.UnixMilli(expected.expires)) || record.CiphertextDigest != [sha256.Size]byte(expected.digest) ||
		(expected.sequence != 0 && record.Sequence != uint64(expected.sequence)) {
		return 0, ErrFriendRequestJournal
	}
	return 1, nil
}
