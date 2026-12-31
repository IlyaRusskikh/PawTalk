package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"time"
)

var (
	ErrDeviceEnvelopeBrokerConflict = errors.New("device envelope broker record does not match reservation")
	ErrDeviceEnvelopeBrokerMissing  = errors.New("stored device envelope is missing from broker")
	ErrDeviceEnvelopeBrokerPending  = errors.New("device envelope broker acceptance unconfirmed")
	ErrDeviceEnvelopeNotPublished   = errors.New("device envelope does not have committed broker acceptance")
)

func deviceEnvelopeBrokerKey(scope FriendCodeScope, key DeviceEnvelopeKey) string {
	digest := sha256.Sum256([]byte("pawtalk-device-mailbox\x00" + scope.RelayID + "\x00" + scope.GenerationID +
		"\x00" + key.SenderID + "\x00" + key.SenderDeviceID + "\x00" + key.EnvelopeID))
	encoded := hex.EncodeToString(digest[:])
	wire := strings.TrimPrefix(key.EnvelopeID, OwnDeviceEnvelopePrefix)
	if _, v2 := ParseDeviceEnvelopeV2ID(wire); v2 {
		return "v2-" + encoded
	}
	return encoded
}

func loadDeviceEnvelope(ctx context.Context, db *sql.DB, scope FriendCodeScope, clock func() time.Time,
	address DeviceEnvelopeAddress) (DeviceMailboxRecord, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	defer tx.Rollback()
	row, err := ReadDeviceEnvelope(ctx, tx, scope, clock(), address)
	if err != nil {
		return DeviceMailboxRecord{}, err
	}
	return row, tx.Commit()
}

func sameDeviceEnvelopeReservation(a, b DeviceMailboxRecord) bool {
	return a.DeviceEnvelopeAddress == b.DeviceEnvelopeAddress && a.SenderGrantID == b.SenderGrantID &&
		a.RecipientGrantID == b.RecipientGrantID && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.CiphertextBytes == b.CiphertextBytes && a.CiphertextDigest == b.CiphertextDigest
}

// PublishDeviceEnvelope stages bytes only for a committed reservation and
// records the exact broker acceptance. The caller must fence the generation
// and serialize effects for this key across broker I/O. A publication sequence
// says nothing about receipt or delivery to a device.
func PublishDeviceEnvelope(ctx context.Context, db *sql.DB, broker FriendRequestBroker, scope FriendCodeScope,
	clock func() time.Time, envelope DeviceEnvelope) (uint64, error) {
	if db == nil || broker == nil || clock == nil || !scope.valid() || !envelope.DeviceEnvelopeAddress.valid() {
		return 0, ErrDeviceEnvelopeUnavailable
	}
	row, err := loadDeviceEnvelope(ctx, db, scope, clock, envelope.DeviceEnvelopeAddress)
	if err != nil {
		return 0, err
	}
	if row.DeviceEnvelopeAddress != envelope.DeviceEnvelopeAddress || row.SenderGrantID != envelope.SenderGrantID ||
		row.RecipientGrantID != envelope.RecipientGrantID || row.ExpiresAt.UnixMilli() != envelope.ExpiresAt.UnixMilli() ||
		row.CiphertextBytes != int64(len(envelope.Ciphertext)) {
		return 0, ErrDeviceEnvelopeConflict
	}
	ciphertext := bytes.Clone(envelope.Ciphertext)
	if row.CiphertextDigest != sha256.Sum256(ciphertext) {
		return 0, ErrDeviceEnvelopeConflict
	}

	key := deviceEnvelopeBrokerKey(scope, envelope.DeviceEnvelopeKey)
	stored, err := broker.Lookup(ctx, key)
	if err != nil {
		return 0, err
	}
	if stored == nil {
		if row.Sequence != 0 {
			return 0, ErrDeviceEnvelopeBrokerMissing
		}
		current, err := loadDeviceEnvelope(ctx, db, scope, clock, envelope.DeviceEnvelopeAddress)
		if err != nil {
			return 0, err
		}
		if current.Sequence != 0 || !sameDeviceEnvelopeReservation(current, row) {
			return 0, ErrDeviceMailboxJournal
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		putErr := broker.PutIfAbsent(ctx, key, ciphertext, row.ExpiresAt)
		stored, err = broker.Lookup(ctx, key)
		if err != nil || stored == nil {
			return 0, errors.Join(ErrDeviceEnvelopeBrokerPending, putErr, err)
		}
	}
	if stored.Sequence == 0 || stored.Sequence > math.MaxInt64 || stored.CiphertextBytes != row.CiphertextBytes ||
		stored.CiphertextDigest != row.CiphertextDigest || !stored.ExpiresAt.Equal(row.ExpiresAt) {
		return 0, ErrDeviceEnvelopeBrokerConflict
	}
	return commitDeviceEnvelopePublication(ctx, db, scope, clock, row, stored.Sequence)
}

func commitDeviceEnvelopePublication(ctx context.Context, db *sql.DB, scope FriendCodeScope, clock func() time.Time,
	row DeviceMailboxRecord, sequence uint64) (uint64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	current, err := ReadDeviceEnvelope(ctx, tx, scope, clock(), row.DeviceEnvelopeAddress)
	if err != nil {
		return 0, err
	}
	if !sameDeviceEnvelopeReservation(current, row) || (row.Sequence != 0 && current.Sequence == 0) {
		return 0, ErrDeviceMailboxJournal
	}
	if (row.Sequence != 0 && row.Sequence != sequence) || (current.Sequence != 0 && current.Sequence != sequence) {
		return 0, ErrDeviceEnvelopeBrokerConflict
	}
	if current.Sequence == 0 {
		result, err := tx.ExecContext(ctx, `
			UPDATE relay_device_mailbox SET broker_sequence = ?
			WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?
				AND recipient_id = ? AND recipient_device_id = ? AND sender_grant_id = ? AND recipient_grant_id = ?
				AND expires_at_ms = ? AND ciphertext_bytes = ? AND ciphertext_digest = ? AND broker_sequence IS NULL`,
			int64(sequence), scope.RelayID, scope.GenerationID, row.SenderID, row.SenderDeviceID, row.EnvelopeID,
			row.RecipientID, row.RecipientDeviceID, row.SenderGrantID, row.RecipientGrantID,
			row.ExpiresAt.UnixMilli(), row.CiphertextBytes, row.CiphertextDigest[:])
		if err != nil {
			return 0, err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		if affected != 1 {
			return 0, ErrDeviceMailboxJournal
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return sequence, nil
}

// ReadPublishedDeviceEnvelope fetches only the indicated committed sequence,
// with the reservation's exact ciphertext size as the backend read ceiling.
// The caller authenticates the addressed device and rechecks authority and
// expiry before handing the returned bytes to it.
func ReadPublishedDeviceEnvelope(ctx context.Context, broker FriendRequestBrokerReader, scope FriendCodeScope,
	row DeviceMailboxRecord) ([]byte, error) {
	if broker == nil || !scope.valid() || !row.DeviceEnvelopeAddress.valid() ||
		!validGrantID(row.SenderGrantID) || !validGrantID(row.RecipientGrantID) {
		return nil, ErrDeviceEnvelopeUnavailable
	}
	if row.Sequence == 0 {
		return nil, ErrDeviceEnvelopeNotPublished
	}
	if row.Sequence > math.MaxInt64 || row.CiphertextBytes <= 0 || row.ExpiresAt.UnixMilli() <= 0 {
		return nil, ErrDeviceMailboxJournal
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	record, err := broker.Get(ctx, deviceEnvelopeBrokerKey(scope, row.DeviceEnvelopeKey), row.Sequence, row.CiphertextBytes)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if record == nil {
		return nil, ErrDeviceEnvelopeBrokerMissing
	}
	if record.Sequence != row.Sequence || int64(len(record.Ciphertext)) != row.CiphertextBytes ||
		!record.ExpiresAt.Equal(row.ExpiresAt) {
		return nil, ErrDeviceEnvelopeBrokerConflict
	}
	ciphertext := bytes.Clone(record.Ciphertext)
	if sha256.Sum256(ciphertext) != row.CiphertextDigest {
		return nil, ErrDeviceEnvelopeBrokerConflict
	}
	return ciphertext, nil
}
