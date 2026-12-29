package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math"
	"time"
)

// OpaqueFriendReceiptEnvelope is a reverse E2EE application receipt. Its
// plaintext meaning is verified by the requesting Client, never by Relay.
// A transport ACK on the forward event is not such a receipt.
type OpaqueFriendReceiptEnvelope struct {
	EventID, ReceiptID                      string
	SenderID, SenderDeviceID, SenderGrantID string
	RecipientID, RecipientDeviceID          string
	ExpiresAt                               time.Time
	Ciphertext                              []byte
}

type OpaqueFriendReceiptRecord struct {
	EventID, ReceiptID                                       string
	SenderID, SenderDeviceID, RecipientID, RecipientDeviceID string
	Digest                                                   [32]byte
	CiphertextBytes                                          int64
	ExpiresAt                                                time.Time
	Sequence                                                 uint64
	Acknowledged                                             bool
}

func readOpaqueFriendReceipt(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	eventID string) (OpaqueFriendReceiptRecord, error) {
	var row OpaqueFriendReceiptRecord
	var digest []byte
	var expiresMS, sequence, acknowledged int64
	err := tx.QueryRowContext(ctx, `SELECT receipt_id,sender_id,sender_device_id,recipient_id,
		recipient_device_id,ciphertext_digest,ciphertext_bytes,expires_at_ms,broker_sequence,acknowledged
		FROM main.relay_friend_opaque_receipts WHERE relay_id=? AND generation_id=? AND event_id=?`,
		scope.RelayID, scope.GenerationID, eventID).Scan(&row.ReceiptID, &row.SenderID,
		&row.SenderDeviceID, &row.RecipientID, &row.RecipientDeviceID, &digest,
		&row.CiphertextBytes, &expiresMS, &sequence, &acknowledged)
	if err != nil {
		return row, err
	}
	if len(digest) != sha256.Size || row.CiphertextBytes <= 0 || sequence < 0 ||
		(acknowledged != 0 && acknowledged != 1) || !validGrantID(row.ReceiptID) || expiresMS <= 0 {
		return OpaqueFriendReceiptRecord{}, ErrOpaqueFriendJournal
	}
	copy(row.Digest[:], digest)
	row.EventID, row.ExpiresAt, row.Sequence = eventID, time.UnixMilli(expiresMS), uint64(sequence)
	row.Acknowledged = acknowledged == 1
	return row, nil
}

func opaqueFriendReceiptAuthorized(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, receipt OpaqueFriendReceiptRecord, senderGrantID string) error {
	event, err := readOpaqueFriendRecord(ctx, tx, scope, receipt.EventID)
	if err != nil || event.Sequence == 0 || !event.ExpiresAt.After(now) ||
		receipt.ExpiresAt.UnixMilli() != event.ExpiresAt.UnixMilli() || receipt.SenderID != event.RecipientID ||
		receipt.SenderDeviceID != event.RecipientDeviceID || receipt.RecipientID != event.SenderID ||
		receipt.RecipientDeviceID != event.SenderDeviceID {
		return ErrOpaqueFriendDenied
	}
	secret, err := hex.DecodeString(event.CapabilityDigest)
	if err != nil || len(secret) != sha256.Size {
		return ErrOpaqueFriendJournal
	}
	var grant string
	err = tx.QueryRowContext(ctx, `SELECT recipient_grant_id FROM main.relay_friend_opaque_capabilities
		WHERE relay_id=? AND generation_id=? AND secret_digest=?`, scope.RelayID,
		scope.GenerationID, secret).Scan(&grant)
	if err != nil || grant != senderGrantID ||
		opaqueFriendPrototypeAuthorized(ctx, tx, scope, now, event) != nil {
		return ErrOpaqueFriendDenied
	}
	return nil
}

// ReserveOpaqueFriendReceipt requires an authenticated exact recipient device
// and the Host-authorized protected writer. At most one immutable receipt may
// be reserved for each published event; this does not consume the separate
// friend-resolution slot used by accept/decline.
func ReserveOpaqueFriendReceipt(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, limits OpaqueFriendLimits, envelope OpaqueFriendReceiptEnvelope) (OpaqueFriendReceiptRecord, bool, error) {
	size := int64(len(envelope.Ciphertext))
	if tx == nil || !scope.valid() || !validOpaqueFriendLimits(limits) || now.UnixMilli() <= 0 ||
		!validGrantID(envelope.EventID) || !validGrantID(envelope.ReceiptID) ||
		!validGrantID(envelope.SenderGrantID) ||
		!validOpaqueFriendPair(envelope.SenderID, envelope.SenderDeviceID,
			envelope.RecipientID, envelope.RecipientDeviceID) ||
		size <= 0 || !envelope.ExpiresAt.After(now) ||
		!envelope.ExpiresAt.Equal(time.UnixMilli(envelope.ExpiresAt.UnixMilli())) ||
		envelope.ExpiresAt.Sub(now) > limits.MaxLifetime {
		return OpaqueFriendReceiptRecord{}, false, ErrOpaqueFriendDenied
	}
	if size > limits.MaxEnvelopeBytes {
		return OpaqueFriendReceiptRecord{}, false, ErrOpaqueFriendCapacity
	}
	row := OpaqueFriendReceiptRecord{EventID: envelope.EventID, ReceiptID: envelope.ReceiptID,
		SenderID: envelope.SenderID, SenderDeviceID: envelope.SenderDeviceID,
		RecipientID: envelope.RecipientID, RecipientDeviceID: envelope.RecipientDeviceID,
		Digest: sha256.Sum256(envelope.Ciphertext), CiphertextBytes: size, ExpiresAt: envelope.ExpiresAt}
	if err := opaqueFriendReceiptAuthorized(ctx, tx, scope, now, row, envelope.SenderGrantID); err != nil {
		return OpaqueFriendReceiptRecord{}, false, err
	}
	existing, err := readOpaqueFriendReceipt(ctx, tx, scope, envelope.EventID)
	if err == nil {
		if existing.EventID != row.EventID || existing.ReceiptID != row.ReceiptID ||
			existing.SenderID != row.SenderID || existing.SenderDeviceID != row.SenderDeviceID ||
			existing.RecipientID != row.RecipientID || existing.RecipientDeviceID != row.RecipientDeviceID ||
			existing.Digest != row.Digest || existing.CiphertextBytes != row.CiphertextBytes ||
			existing.ExpiresAt.UnixMilli() != row.ExpiresAt.UnixMilli() {
			return OpaqueFriendReceiptRecord{}, false, ErrOpaqueFriendConflict
		}
		return existing, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return OpaqueFriendReceiptRecord{}, false, err
	}
	var used, reserved, repeated int64
	err = tx.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM main.relay_friend_opaque_receipts WHERE relay_id=? AND generation_id=?),
		(SELECT COALESCE(SUM(ciphertext_bytes),0) FROM main.relay_friend_opaque_events
			WHERE relay_id=? AND generation_id=? AND expires_at_ms>?) +
		(SELECT COALESCE(SUM(ciphertext_bytes),0) FROM main.relay_friend_opaque_receipts
			WHERE relay_id=? AND generation_id=? AND expires_at_ms>?),
		(SELECT COUNT(*) FROM main.relay_friend_opaque_receipts WHERE relay_id=? AND generation_id=? AND receipt_id=?)`,
		scope.RelayID, scope.GenerationID, scope.RelayID, scope.GenerationID, now.UnixMilli(),
		scope.RelayID, scope.GenerationID, now.UnixMilli(), scope.RelayID, scope.GenerationID,
		envelope.ReceiptID).Scan(&used, &reserved, &repeated)
	if err != nil {
		return OpaqueFriendReceiptRecord{}, false, err
	}
	if repeated != 0 {
		return OpaqueFriendReceiptRecord{}, false, ErrOpaqueFriendConflict
	}
	if used >= limits.MaxRetainedEvents || reserved > limits.MaxReservedBytes-size {
		return OpaqueFriendReceiptRecord{}, false, ErrOpaqueFriendCapacity
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_friend_opaque_receipts
		(relay_id,generation_id,event_id,receipt_id,sender_id,sender_device_id,recipient_id,
		recipient_device_id,ciphertext_digest,ciphertext_bytes,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID, row.EventID,
		row.ReceiptID, row.SenderID, row.SenderDeviceID, row.RecipientID,
		row.RecipientDeviceID, row.Digest[:], row.CiphertextBytes, row.ExpiresAt.UnixMilli())
	return row, false, err
}

func OpaqueFriendReceiptBrokerKey(scope FriendCodeScope, receiptID string) (string, error) {
	if !scope.valid() || !validGrantID(receiptID) {
		return "", ErrOpaqueFriendDenied
	}
	digest := sha256.Sum256([]byte("pawtalk-friend-opaque-receipt-v1\x00" + scope.RelayID + "\x00" +
		scope.GenerationID + "\x00" + receiptID))
	return hex.EncodeToString(digest[:]), nil
}

// PublishOpaqueFriendReceipt follows the same exact-byte, readback and
// post-writer authority checks as the forward event journal.
func PublishOpaqueFriendReceipt(ctx context.Context, db *sql.DB, broker FriendRequestBroker,
	scope FriendCodeScope, clock func() time.Time, eventID, senderGrantID string,
	ciphertext []byte) (uint64, error) {
	if db == nil || broker == nil || clock == nil || !validGrantID(eventID) ||
		!validGrantID(senderGrantID) || len(ciphertext) == 0 {
		return 0, ErrOpaqueFriendDenied
	}
	now := clock()
	if now.UnixMilli() <= 0 {
		return 0, ErrOpaqueFriendDenied
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	row, err := readOpaqueFriendReceipt(ctx, tx, scope, eventID)
	if err == nil && (row.Digest != sha256.Sum256(ciphertext) || row.CiphertextBytes != int64(len(ciphertext))) {
		err = ErrOpaqueFriendConflict
	}
	if err == nil {
		err = opaqueFriendReceiptAuthorized(ctx, tx, scope, now, row, senderGrantID)
	}
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	key, err := OpaqueFriendReceiptBrokerKey(scope, row.ReceiptID)
	if err != nil {
		return 0, err
	}
	stored, err := broker.Lookup(ctx, key)
	if err != nil {
		return 0, err
	}
	if stored == nil {
		if row.Sequence != 0 {
			return 0, ErrOpaqueFriendJournal
		}
		putErr := broker.PutIfAbsent(ctx, key, bytes.Clone(ciphertext), row.ExpiresAt)
		stored, err = broker.Lookup(ctx, key)
		if err != nil || stored == nil {
			return 0, errors.Join(ErrOpaqueFriendJournal, putErr, err)
		}
	}
	if stored.Sequence == 0 || stored.Sequence > math.MaxInt64 ||
		stored.CiphertextBytes != row.CiphertextBytes || stored.CiphertextDigest != row.Digest ||
		!stored.ExpiresAt.Equal(row.ExpiresAt) || (row.Sequence != 0 && row.Sequence != stored.Sequence) {
		return 0, ErrOpaqueFriendConflict
	}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	current, err := readOpaqueFriendReceipt(ctx, tx, scope, eventID)
	if err != nil || current != row {
		return 0, ErrOpaqueFriendJournal
	}
	last := now
	checkCurrent := func() error {
		fresh := clock()
		if fresh.UnixMilli() <= 0 || fresh.Before(last) || !current.ExpiresAt.After(fresh) {
			return ErrOpaqueFriendDenied
		}
		last = fresh
		return opaqueFriendReceiptAuthorized(ctx, tx, scope, fresh, current, senderGrantID)
	}
	if err := checkCurrent(); err != nil {
		return 0, err
	}
	if row.Sequence == 0 {
		result, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_opaque_receipts SET broker_sequence=?
			WHERE relay_id=? AND generation_id=? AND event_id=? AND broker_sequence=0`,
			stored.Sequence, scope.RelayID, scope.GenerationID, eventID)
		if err != nil {
			return 0, err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return 0, ErrOpaqueFriendJournal
		}
	}
	if err := checkCurrent(); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	finished := clock()
	if finished.UnixMilli() <= 0 || finished.Before(last) || !current.ExpiresAt.After(finished) {
		return 0, ErrOpaqueFriendDenied
	}
	return stored.Sequence, nil
}
