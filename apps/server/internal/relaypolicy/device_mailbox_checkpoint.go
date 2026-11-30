package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
)

// VerifyDeviceMailboxBrokerCheckpoint reconciles a private device-only broker
// with the frozen SQLite snapshot. Broker record count is checked by the caller
// against the returned matched count, so keys absent from this ledger cannot
// enter a checkpoint. A slot surviving TTL cleanup authorizes only a terminal
// marker with the same reserved charge, never delivery of ciphertext.
func VerifyDeviceMailboxBrokerCheckpoint(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	budget DeviceMailboxBrokerBudget, maxPayload int64,
	lookup func(context.Context, string) (*BrokerFriendRequest, bool, error)) (uint64, error) {
	pinned, err := InspectDeviceMailboxBrokerBudget(ctx, tx, scope, budget)
	if err != nil {
		return 0, err
	}
	if !pinned || maxPayload <= 0 || lookup == nil {
		return 0, ErrDeviceMailboxJournal
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT s.sender_id, s.sender_device_id, s.envelope_id, s.charged_bytes,
		       m.ciphertext_bytes, m.ciphertext_digest, m.expires_at_ms, m.broker_sequence, m.recipient_id, m.recipient_device_id,
		       a.envelope_id IS NOT NULL, r.envelope_id IS NOT NULL
		  FROM main.relay_device_mailbox_broker_slots AS s
		  LEFT JOIN main.relay_device_mailbox AS m USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		  LEFT JOIN main.relay_device_mailbox_ack AS a USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		  LEFT JOIN main.relay_device_mailbox_released AS r USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		 WHERE s.relay_id = ? AND s.generation_id = ?`, scope.RelayID, scope.GenerationID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count uint64
	for rows.Next() {
		var key DeviceEnvelopeKey
		var charged int64
		var size, expires, sequence sql.NullInt64
		var recipient, recipientDevice sql.NullString
		var digest []byte
		var acknowledged, released bool
		if err := rows.Scan(&key.SenderID, &key.SenderDeviceID, &key.EnvelopeID, &charged,
			&size, &digest, &expires, &sequence, &recipient, &recipientDevice, &acknowledged, &released); err != nil {
			return 0, err
		}
		if !validGrantID(key.SenderID) || !validGrantID(key.SenderDeviceID) || !validDeviceEnvelopeStorageID(key.EnvelopeID) ||
			(acknowledged && (!sequence.Valid || sequence.Int64 <= 0)) || (released && !acknowledged) {
			return 0, ErrDeviceMailboxJournal
		}
		if size.Valid && (size.Int64 <= 0 || size.Int64 > maxPayload ||
			!expires.Valid || expires.Int64 <= 0 || len(digest) != sha256.Size ||
			!(DeviceEnvelopeAddress{DeviceEnvelopeKey: key, RecipientID: recipient.String, RecipientDeviceID: recipientDevice.String}).valid()) {
			return 0, ErrDeviceMailboxJournal
		}
		record, terminal, err := lookup(ctx, deviceEnvelopeBrokerKey(scope, key))
		if err != nil {
			return 0, err
		}
		switch {
		case !size.Valid:
			if record == nil || !terminal || record.CiphertextBytes <= 0 || record.CiphertextBytes > maxPayload ||
				record.CiphertextBytes > budget.MaxBytes-budget.PayloadOverheadBytes ||
				charged != max(record.CiphertextBytes+budget.PayloadOverheadBytes, budget.MarkerBytes) {
				return 0, ErrDeviceMailboxJournal
			}
		case !sequence.Valid:
			if record != nil {
				return 0, ErrDeviceMailboxJournal
			}
			continue
		default:
			if record == nil || terminal != released || sequence.Int64 <= 0 || uint64(sequence.Int64) != record.Sequence ||
				size.Int64 != record.CiphertextBytes || expires.Int64 != record.ExpiresAt.UnixMilli() ||
				[sha256.Size]byte(digest) != record.CiphertextDigest {
				return 0, ErrDeviceMailboxJournal
			}
		}
		count++
	}
	return count, rows.Err()
}
