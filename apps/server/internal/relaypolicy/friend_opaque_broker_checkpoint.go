package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"
)

const opaqueFriendCheckpointMaxRows = 100_000

// VerifyOpaqueFriendBrokerCheckpoint compares the frozen payload ledger with
// every corresponding broker record. It proves consistency of this snapshot,
// not freshness: only an independently retained final checkpoint can do that.
// An acknowledged transport item remains counted while its ciphertext exists.
func VerifyOpaqueFriendBrokerCheckpoint(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	limits OpaqueFriendLimits, lookup func(context.Context, string) (*BrokerFriendRequest, bool, error)) (uint64, error) {
	if tx == nil || !scope.valid() || !validOpaqueFriendLimits(limits) ||
		limits.MaxRetainedEvents > opaqueFriendCheckpointMaxRows || lookup == nil {
		return 0, ErrOpaqueFriendJournal
	}
	if err := requireOpaqueFriendLedgerSchema(ctx, tx); err != nil {
		return 0, ErrOpaqueFriendJournal
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.event_id,e.sender_id,e.sender_device_id,e.recipient_id,
		e.recipient_device_id,e.secret_digest,e.ciphertext_digest,e.ciphertext_bytes,
		e.expires_at_ms,e.broker_sequence,e.acknowledged,c.secret_digest
		FROM main.relay_friend_opaque_events AS e
		LEFT JOIN main.relay_friend_opaque_capabilities AS c
			ON c.relay_id=e.relay_id AND c.generation_id=e.generation_id AND c.secret_digest=e.secret_digest
		WHERE e.relay_id=? AND e.generation_id=? ORDER BY e.event_id LIMIT ?`,
		scope.RelayID, scope.GenerationID, limits.MaxRetainedEvents+1)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count, retained uint64
	for rows.Next() {
		var eventID, senderID, senderDeviceID, recipientID, recipientDeviceID string
		var secret, digest, capability []byte
		var size, expiresMS, sequence, acknowledged int64
		if err := rows.Scan(&eventID, &senderID, &senderDeviceID, &recipientID, &recipientDeviceID,
			&secret, &digest, &size, &expiresMS, &sequence, &acknowledged, &capability); err != nil {
			return 0, err
		}
		retained++
		if retained > uint64(limits.MaxRetainedEvents) || !validGrantID(eventID) ||
			!validOpaqueFriendPair(senderID, senderDeviceID, recipientID, recipientDeviceID) ||
			len(secret) != sha256.Size || len(capability) != sha256.Size ||
			len(digest) != sha256.Size || size <= 0 || size > limits.MaxEnvelopeBytes ||
			expiresMS <= 0 || sequence < 0 || acknowledged < 0 || acknowledged > 1 ||
			(acknowledged == 1 && sequence == 0) {
			return 0, ErrOpaqueFriendJournal
		}
		key, err := OpaqueFriendPrototypeBrokerKey(scope, eventID)
		if err != nil {
			return 0, err
		}
		record, terminal, err := lookup(ctx, key)
		if err != nil {
			return 0, err
		}
		if sequence == 0 {
			if record != nil || terminal {
				return 0, ErrOpaqueFriendJournal
			}
			continue
		}
		if terminal || record == nil || record.Sequence != uint64(sequence) ||
			record.CiphertextBytes != size || !record.ExpiresAt.Equal(time.UnixMilli(expiresMS)) ||
			record.CiphertextDigest != [sha256.Size]byte(digest) {
			return 0, ErrOpaqueFriendJournal
		}
		count++
	}
	return count, rows.Err()
}
