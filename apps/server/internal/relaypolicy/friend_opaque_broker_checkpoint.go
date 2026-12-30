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
		e.expires_at_ms,e.broker_sequence,e.acknowledged,c.secret_digest,r.released_at_ms,
		EXISTS(SELECT 1 FROM main.relay_friend_opaque_receipts AS a WHERE a.relay_id=e.relay_id
			AND a.generation_id=e.generation_id AND a.event_id=e.event_id AND a.acknowledged=1)
		FROM main.relay_friend_opaque_events AS e
		LEFT JOIN main.relay_friend_opaque_capabilities AS c
			ON c.relay_id=e.relay_id AND c.generation_id=e.generation_id AND c.secret_digest=e.secret_digest
		LEFT JOIN main.relay_friend_opaque_event_released AS r
			ON r.relay_id=e.relay_id AND r.generation_id=e.generation_id AND r.event_id=e.event_id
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
		var releasedAt sql.NullInt64
		var receiptAcknowledged bool
		if err := rows.Scan(&eventID, &senderID, &senderDeviceID, &recipientID, &recipientDeviceID,
			&secret, &digest, &size, &expiresMS, &sequence, &acknowledged, &capability,
			&releasedAt, &receiptAcknowledged); err != nil {
			return 0, err
		}
		retained++
		if retained > uint64(limits.MaxRetainedEvents) || !validGrantID(eventID) ||
			!validOpaqueFriendPair(senderID, senderDeviceID, recipientID, recipientDeviceID) ||
			len(secret) != sha256.Size || len(capability) != sha256.Size ||
			len(digest) != sha256.Size || size <= 0 || size > limits.MaxEnvelopeBytes ||
			expiresMS <= 0 || sequence < 0 || acknowledged < 0 || acknowledged > 1 ||
			(acknowledged == 1 && sequence == 0) ||
			(releasedAt.Valid && (releasedAt.Int64 <= 0 ||
				(releasedAt.Int64 < expiresMS && (acknowledged == 0 || !receiptAcknowledged)))) {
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
		if sequence == 0 && !releasedAt.Valid {
			if record != nil || terminal {
				return 0, ErrOpaqueFriendJournal
			}
			continue
		}
		// A publish may have reached the broker while its SQLite sequence stayed
		// zero. The durable terminal marker proves that any such source is gone;
		// never rewrite the unknown sequence to zero to hide it.
		if terminal != releasedAt.Valid || record == nil ||
			(sequence != 0 && record.Sequence != uint64(sequence)) ||
			record.CiphertextBytes != size || !record.ExpiresAt.Equal(time.UnixMilli(expiresMS)) ||
			record.CiphertextDigest != [sha256.Size]byte(digest) {
			return 0, ErrOpaqueFriendJournal
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	var orphan int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_friend_opaque_event_released AS r
		LEFT JOIN main.relay_friend_opaque_events AS e USING (relay_id,generation_id,event_id)
		WHERE r.relay_id=? AND r.generation_id=? AND e.event_id IS NULL`,
		scope.RelayID, scope.GenerationID).Scan(&orphan); err != nil || orphan != 0 {
		return 0, ErrOpaqueFriendJournal
	}
	receipts, err := tx.QueryContext(ctx, `SELECT r.event_id,r.receipt_id,r.sender_id,r.sender_device_id,
		r.recipient_id,r.recipient_device_id,r.ciphertext_digest,r.ciphertext_bytes,
		r.expires_at_ms,r.broker_sequence,r.acknowledged,d.released_at_ms,e.sender_id,e.sender_device_id,
		e.recipient_id,e.recipient_device_id,e.expires_at_ms,e.broker_sequence
		FROM main.relay_friend_opaque_receipts AS r
		LEFT JOIN main.relay_friend_opaque_receipt_released AS d
			ON d.relay_id=r.relay_id AND d.generation_id=r.generation_id AND d.event_id=r.event_id
		LEFT JOIN main.relay_friend_opaque_events AS e
			ON e.relay_id=r.relay_id AND e.generation_id=r.generation_id AND e.event_id=r.event_id
		WHERE r.relay_id=? AND r.generation_id=? ORDER BY r.event_id LIMIT ?`,
		scope.RelayID, scope.GenerationID, limits.MaxRetainedEvents+1)
	if err != nil {
		return 0, err
	}
	defer receipts.Close()
	retained = 0
	for receipts.Next() {
		var eventID, receiptID, senderID, senderDeviceID, recipientID, recipientDeviceID string
		var eventSender, eventSenderDevice, eventRecipient, eventRecipientDevice sql.NullString
		var eventExpiry, eventSequence sql.NullInt64
		var digest []byte
		var size, expiresMS, sequence, acknowledged int64
		var releasedAt sql.NullInt64
		if err := receipts.Scan(&eventID, &receiptID, &senderID, &senderDeviceID,
			&recipientID, &recipientDeviceID, &digest, &size, &expiresMS, &sequence,
			&acknowledged, &releasedAt, &eventSender, &eventSenderDevice, &eventRecipient,
			&eventRecipientDevice, &eventExpiry, &eventSequence); err != nil {
			return 0, err
		}
		retained++
		if retained > uint64(limits.MaxRetainedEvents) || !validGrantID(eventID) || !validGrantID(receiptID) ||
			!validOpaqueFriendPair(senderID, senderDeviceID, recipientID, recipientDeviceID) ||
			!eventSender.Valid || !eventSenderDevice.Valid || !eventRecipient.Valid || !eventRecipientDevice.Valid ||
			!eventExpiry.Valid || !eventSequence.Valid || eventSequence.Int64 <= 0 ||
			senderID != eventRecipient.String || senderDeviceID != eventRecipientDevice.String ||
			recipientID != eventSender.String || recipientDeviceID != eventSenderDevice.String ||
			expiresMS != eventExpiry.Int64 || len(digest) != sha256.Size ||
			size <= 0 || size > limits.MaxEnvelopeBytes || sequence < 0 ||
			acknowledged < 0 || acknowledged > 1 || (acknowledged == 1 && sequence == 0) ||
			(releasedAt.Valid && (releasedAt.Int64 <= 0 ||
				(releasedAt.Int64 < expiresMS && acknowledged == 0))) {
			return 0, ErrOpaqueFriendJournal
		}
		key, err := OpaqueFriendReceiptBrokerKey(scope, receiptID)
		if err != nil {
			return 0, err
		}
		record, terminal, err := lookup(ctx, key)
		if err != nil {
			return 0, err
		}
		if sequence == 0 && !releasedAt.Valid {
			if record != nil || terminal {
				return 0, ErrOpaqueFriendJournal
			}
			continue
		}
		if terminal != releasedAt.Valid || record == nil ||
			(sequence != 0 && record.Sequence != uint64(sequence)) ||
			record.CiphertextBytes != size || !record.ExpiresAt.Equal(time.UnixMilli(expiresMS)) ||
			record.CiphertextDigest != [sha256.Size]byte(digest) {
			return 0, ErrOpaqueFriendJournal
		}
		count++
	}
	if err := receipts.Err(); err != nil {
		return 0, err
	}
	if err := receipts.Close(); err != nil {
		return 0, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_friend_opaque_receipt_released AS d
		LEFT JOIN main.relay_friend_opaque_receipts AS r USING (relay_id,generation_id,event_id)
		WHERE d.relay_id=? AND d.generation_id=? AND r.event_id IS NULL`,
		scope.RelayID, scope.GenerationID).Scan(&orphan); err != nil || orphan != 0 {
		return 0, ErrOpaqueFriendJournal
	}
	return count, nil
}
