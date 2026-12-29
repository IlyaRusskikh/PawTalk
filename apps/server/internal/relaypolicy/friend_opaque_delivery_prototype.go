package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

const OpaqueFriendPrototypePageLimit = 16
const opaqueFriendPrototypeScanLimit = 64

type OpaqueFriendPrototypeInboxItem struct {
	SenderID       string
	SenderDeviceID string
	RequestID      string
	EventID        string
	Sequence       uint64
	ExpiresAt      time.Time
}

type OpaqueFriendPrototypeCursor struct {
	Sequence uint64
	EventID  string
}

// ListOpaqueFriendPrototypeEventsForDevice runs only in the caller's current
// host-authorized writer snapshot, with recipient identity taken from a bound
// TLS device session. It never consults or modifies the legacy v1 inbox.
func ListOpaqueFriendPrototypeEventsForDevice(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, recipientID, recipientDeviceID, recipientGrantID string, after OpaqueFriendPrototypeCursor,
) ([]OpaqueFriendPrototypeInboxItem, *OpaqueFriendPrototypeCursor, error) {
	if tx == nil || !scope.valid() || now.UnixMilli() <= 0 || !validGrantID(recipientID) ||
		!validFriendRequestDeviceID(recipientDeviceID) || !validGrantID(recipientGrantID) ||
		((after.EventID == "") != (after.Sequence == 0)) ||
		(after.EventID != "" && !validGrantID(after.EventID)) {
		return nil, nil, ErrOpaqueFriendDenied
	}
	recipientUntil, err := ActiveGrantExpiry(ctx, tx, now.UnixMilli(), recipientID, recipientGrantID)
	if err != nil {
		return nil, nil, ErrOpaqueFriendDenied
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.event_id,e.broker_sequence,c.sender_id,c.sender_device_id,c.sender_grant_id,c.request_id
		FROM relay_friend_opaque_events e
		JOIN relay_friend_opaque_capabilities c USING (relay_id,generation_id,secret_digest)
		WHERE e.relay_id=? AND e.generation_id=? AND e.recipient_id=? AND e.recipient_device_id=?
		AND c.recipient_grant_id=? AND (e.broker_sequence>? OR
			(e.broker_sequence=? AND e.event_id>?)) AND e.broker_sequence>0
		AND e.acknowledged=0 AND e.expires_at_ms>? AND c.expires_at_ms>?
		AND c.revoked_at_ms=0
		ORDER BY e.broker_sequence,e.event_id LIMIT ?`, scope.RelayID, scope.GenerationID, recipientID,
		recipientDeviceID, recipientGrantID, after.Sequence, after.Sequence, after.EventID,
		now.UnixMilli(), now.UnixMilli(),
		opaqueFriendPrototypeScanLimit+1)
	if err != nil {
		return nil, nil, err
	}
	type candidate struct {
		cursor                                             OpaqueFriendPrototypeCursor
		senderID, senderDeviceID, senderGrantID, requestID string
	}
	var candidates []candidate
	for rows.Next() {
		var entry candidate
		if err := rows.Scan(&entry.cursor.EventID, &entry.cursor.Sequence,
			&entry.senderID, &entry.senderDeviceID, &entry.senderGrantID, &entry.requestID); err != nil {
			rows.Close()
			return nil, nil, err
		}
		candidates = append(candidates, entry)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, nil, err
	}
	items := make([]OpaqueFriendPrototypeInboxItem, 0, OpaqueFriendPrototypePageLimit)
	processed := 0
	for _, entry := range candidates {
		if processed == opaqueFriendPrototypeScanLimit || len(items) == OpaqueFriendPrototypePageLimit {
			break
		}
		processed++
		row, err := readOpaqueFriendRecord(ctx, tx, scope, entry.cursor.EventID)
		if err != nil || row.RecipientID != recipientID || row.RecipientDeviceID != recipientDeviceID ||
			row.Sequence != entry.cursor.Sequence || row.Acknowledged || !row.ExpiresAt.After(now) ||
			row.SenderID != entry.senderID || row.SenderDeviceID != entry.senderDeviceID {
			return nil, nil, ErrOpaqueFriendJournal
		}
		// A revoked or shortened sender grant makes only this event
		// ineligible. Advancing the cursor over it keeps later senders
		// reachable without an unbounded scan in one request.
		senderUntil, err := ActiveGrantExpiry(ctx, tx, now.UnixMilli(), entry.senderID, entry.senderGrantID)
		if errors.Is(err, ErrGrantNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if row.ExpiresAt.UnixMilli() > senderUntil || row.ExpiresAt.UnixMilli() > recipientUntil {
			continue
		}
		if err := opaqueFriendPrototypeAuthorized(ctx, tx, scope, now, row); err != nil {
			return nil, nil, err
		}
		if !validGrantID(entry.requestID) {
			return nil, nil, ErrOpaqueFriendJournal
		}
		items = append(items, OpaqueFriendPrototypeInboxItem{SenderID: row.SenderID,
			SenderDeviceID: row.SenderDeviceID,
			RequestID:      entry.requestID,
			EventID:        entry.cursor.EventID, Sequence: row.Sequence, ExpiresAt: row.ExpiresAt})
	}
	var next *OpaqueFriendPrototypeCursor
	if processed > 0 && processed < len(candidates) {
		cursor := candidates[processed-1].cursor
		next = &cursor
	}
	return items, next, nil
}

func loadOpaqueFriendPrototypeDelivery(ctx context.Context, db *sql.DB, gate FriendRequestDeliveryGate,
	scope FriendCodeScope, now time.Time, target FriendRequestDeliveryTarget) (OpaqueFriendRecord, time.Time, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return OpaqueFriendRecord{}, time.Time{}, err
	}
	defer tx.Rollback()
	authority, err := gate.CheckRecipient(ctx, tx, scope, target)
	if err != nil || !validGrantID(authority.GrantID) || !authority.ExpiresAt.After(now) {
		return OpaqueFriendRecord{}, time.Time{}, ErrOpaqueFriendDenied
	}
	row, err := readOpaqueFriendRecord(ctx, tx, scope, target.RequestID)
	if err != nil {
		return OpaqueFriendRecord{}, time.Time{}, ErrOpaqueFriendDenied
	}
	if row.SenderID != target.RequesterID || row.RecipientID != target.RecipientID ||
		row.RecipientDeviceID != target.RecipientDeviceID || row.Sequence == 0 || row.Acknowledged ||
		!row.ExpiresAt.After(now) || !target.RequireAddress {
		return OpaqueFriendRecord{}, time.Time{}, ErrOpaqueFriendDenied
	}
	var recipientGrant string
	secret, err := opaqueSecretBytes(row.CapabilityDigest)
	if err != nil {
		return OpaqueFriendRecord{}, time.Time{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT recipient_grant_id FROM relay_friend_opaque_capabilities
		WHERE relay_id=? AND generation_id=? AND secret_digest=?`, scope.RelayID, scope.GenerationID,
		secret).Scan(&recipientGrant)
	if err != nil || recipientGrant != authority.GrantID {
		return OpaqueFriendRecord{}, time.Time{}, ErrOpaqueFriendDenied
	}
	if err := opaqueFriendPrototypeAuthorized(ctx, tx, scope, now, row); err != nil {
		return OpaqueFriendRecord{}, time.Time{}, err
	}
	return row, authority.ExpiresAt, tx.Commit()
}

// DispatchOpaqueFriendPrototypeEvent reuses the established exact-recipient
// delivery gate. Its bounded handoff is neither transport settlement nor an
// authenticated application receipt. No stock server adapter calls this yet.
func DispatchOpaqueFriendPrototypeEvent(ctx context.Context, db *sql.DB, broker FriendRequestBrokerReader,
	gate FriendRequestDeliveryGate, scope FriendCodeScope, clock func() time.Time,
	target FriendRequestDeliveryTarget, send func(context.Context, []byte, time.Time) error) error {
	if db == nil || broker == nil || gate == nil || clock == nil || send == nil || !scope.valid() ||
		!validGrantID(target.RequesterID) || !validGrantID(target.RequestID) || !validGrantID(target.RecipientID) ||
		!validFriendRequestDeviceID(target.RecipientDeviceID) || !target.RequireAddress {
		return ErrOpaqueFriendDenied
	}
	row, _, err := loadOpaqueFriendPrototypeDelivery(ctx, db, gate, scope, clock(), target)
	if err != nil {
		return err
	}
	key, err := OpaqueFriendPrototypeBrokerKey(scope, target.RequestID)
	if err != nil {
		return err
	}
	record, err := broker.Get(ctx, key, row.Sequence, row.CiphertextBytes)
	if err != nil {
		return err
	}
	if record == nil || record.Sequence != row.Sequence || int64(len(record.Ciphertext)) != row.CiphertextBytes ||
		record.ExpiresAt.UnixMilli() != row.ExpiresAt.UnixMilli() ||
		sha256.Sum256(record.Ciphertext) != row.Digest {
		return ErrOpaqueFriendConflict
	}
	held, release, err := gate.HoldDelivery(ctx, scope, target)
	if err != nil {
		return err
	}
	if release == nil || held == nil {
		return ErrOpaqueFriendDenied
	}
	defer release()
	if _, ok := held.Deadline(); !ok {
		return ErrOpaqueFriendDenied
	}
	current, authorityExpiry, err := loadOpaqueFriendPrototypeDelivery(held, db, gate, scope, clock(), target)
	if err != nil {
		return err
	}
	if current != row {
		return ErrOpaqueFriendJournal
	}
	now := clock()
	if !row.ExpiresAt.After(now) || !authorityExpiry.After(now) {
		return ErrOpaqueFriendDenied
	}
	handoff, cancel := context.WithTimeout(held, min(friendRequestHandoffLimit,
		row.ExpiresAt.Sub(now), authorityExpiry.Sub(now)))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, bytes.Clone(record.Ciphertext), row.ExpiresAt); err != nil {
		return err
	}
	return handoff.Err()
}

// AcknowledgeOpaqueFriendPrototypeTransport records only an authenticated
// recipient-device claim that it committed the exact ciphertext. It must not
// be reported as a signed application receipt or release broker quota.
func AcknowledgeOpaqueFriendPrototypeTransport(ctx context.Context, tx *sql.Tx,
	scope FriendCodeScope, now time.Time, target FriendRequestDeliveryTarget,
	recipientGrantID string, digest [32]byte) error {
	if tx == nil || !scope.valid() || !target.RequireAddress ||
		!validGrantID(recipientGrantID) || !validFriendRequestDeviceID(target.RecipientDeviceID) {
		return ErrOpaqueFriendDenied
	}
	row, err := readOpaqueFriendRecord(ctx, tx, scope, target.RequestID)
	if err != nil || row.SenderID != target.RequesterID || row.RecipientID != target.RecipientID ||
		row.RecipientDeviceID != target.RecipientDeviceID || row.Sequence == 0 ||
		!row.ExpiresAt.After(now) || row.Digest != digest {
		return ErrOpaqueFriendDenied
	}
	secret, err := opaqueSecretBytes(row.CapabilityDigest)
	if err != nil {
		return err
	}
	var boundGrant string
	if err := tx.QueryRowContext(ctx, `SELECT recipient_grant_id FROM relay_friend_opaque_capabilities
		WHERE relay_id=? AND generation_id=? AND secret_digest=?`, scope.RelayID, scope.GenerationID,
		secret).Scan(&boundGrant); err != nil || boundGrant != recipientGrantID {
		return ErrOpaqueFriendDenied
	}
	if err := opaqueFriendPrototypeAuthorized(ctx, tx, scope, now, row); err != nil {
		return err
	}
	if row.Acknowledged {
		return nil
	}
	result, err := tx.ExecContext(ctx, `UPDATE relay_friend_opaque_events SET acknowledged=1
		WHERE relay_id=? AND generation_id=? AND event_id=? AND acknowledged=0`,
		scope.RelayID, scope.GenerationID, target.RequestID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return ErrOpaqueFriendJournal
	}
	return nil
}

func opaqueSecretBytes(digest string) ([]byte, error) {
	decoded, err := hex.DecodeString(digest)
	if err != nil || len(decoded) != 32 {
		return nil, ErrOpaqueFriendJournal
	}
	return decoded, nil
}
