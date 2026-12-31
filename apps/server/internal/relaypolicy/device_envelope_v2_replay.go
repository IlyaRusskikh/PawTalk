package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Every v2 packet is bounded by its issue time, regardless of the operator's
// shorter retention policy. The longest possible retry remains 30 days.
const DeviceEnvelopeV2ReplayHorizon = 30 * 24 * time.Hour
const deviceEnvelopeV2FutureSkew = 5 * time.Minute

// CheckDeviceEnvelopeV2New rejects a retired exact ID and an issue time at or
// below the durable sender-device floor. Existing committed exact retries are
// resolved before this check by the caller.
func CheckDeviceEnvelopeV2New(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	key DeviceEnvelopeKey, now, expires time.Time) error {
	if tx == nil || !scope.valid() || !validGrantID(key.SenderID) || !validGrantID(key.SenderDeviceID) {
		return ErrDeviceEnvelopeUnavailable
	}
	wire := strings.TrimPrefix(key.EnvelopeID, OwnDeviceEnvelopePrefix)
	issuedMS, v2 := ParseDeviceEnvelopeV2ID(wire)
	if !v2 || !expires.After(now) || issuedMS > now.Add(deviceEnvelopeV2FutureSkew).UnixMilli() ||
		expires.UnixMilli() > issuedMS+DeviceEnvelopeV2ReplayHorizon.Milliseconds() {
		return ErrDeviceEnvelopeUnavailable
	}
	var floor int64
	err := tx.QueryRowContext(ctx, `SELECT issued_floor_ms FROM main.relay_device_mailbox_v2_replay_floor
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ?`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID).Scan(&floor)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if issuedMS <= floor {
		return ErrDeviceEnvelopeConflict
	}
	var retired bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox_v2_retired
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?)`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID).Scan(&retired)
	if err != nil {
		return err
	}
	if retired {
		return ErrDeviceEnvelopeConflict
	}
	return nil
}

// RecordDeviceEnvelopeV2Retirement is the SQLite half of a broker-confirmed
// physical retirement. The caller must first prove terminal broker absence.
// The compact tombstone remains until every possible packet from this issue
// time is beyond the maximum replay horizon.
func RecordDeviceEnvelopeV2Retirement(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, key DeviceEnvelopeKey) error {
	if tx == nil || !scope.valid() || !validGrantID(key.SenderID) || !validGrantID(key.SenderDeviceID) {
		return ErrDeviceEnvelopeUnavailable
	}
	wire := strings.TrimPrefix(key.EnvelopeID, OwnDeviceEnvelopePrefix)
	issuedMS, v2 := ParseDeviceEnvelopeV2ID(wire)
	if !v2 {
		return ErrDeviceEnvelopeUnavailable
	}
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO main.relay_device_mailbox_v2_retired
		(relay_id, generation_id, sender_id, sender_device_id, envelope_id, issued_at_ms)
		VALUES (?, ?, ?, ?, ?, ?)`, scope.RelayID, scope.GenerationID, key.SenderID,
		key.SenderDeviceID, key.EnvelopeID, issuedMS)
	return err
}

// PrepareDeviceEnvelopeV2Retirement records the exact terminal marker that a
// broker-confirmed cleanup is about to remove. A surviving intent makes a
// crash between deleting the marker and finalizing SQL distinguishable from
// an unexplained missing ciphertext. The caller must have confirmed the
// terminal marker outside this transaction.
func PrepareDeviceEnvelopeV2Retirement(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	record DeviceMailboxRecord, now time.Time) error {
	if tx == nil || !scope.valid() || record.Sequence == 0 && record.ExpiresAt.After(now) {
		return ErrDeviceEnvelopeUnavailable
	}
	wire := strings.TrimPrefix(record.EnvelopeID, OwnDeviceEnvelopePrefix)
	if _, v2 := ParseDeviceEnvelopeV2ID(wire); !v2 {
		return ErrDeviceEnvelopeUnavailable
	}
	current, err := lookupDeviceEnvelope(ctx, tx, scope, DeviceEnvelopeAddress{DeviceEnvelopeKey: record.DeviceEnvelopeKey})
	if err != nil {
		return err
	}
	if current != record {
		return ErrDeviceMailboxJournal
	}
	var acknowledged, released bool
	err = tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM relay_device_mailbox_ack WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?),
		EXISTS (SELECT 1 FROM relay_device_mailbox_released WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?)`,
		scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID,
		scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID).Scan(&acknowledged, &released)
	if err != nil {
		return err
	}
	if record.ExpiresAt.After(now) && (!acknowledged || !released) {
		return ErrDeviceEnvelopeUnavailable
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO main.relay_device_mailbox_v2_retire_intent
		(relay_id, generation_id, sender_id, sender_device_id, envelope_id, ciphertext_bytes,
		 ciphertext_digest, expires_at_ms, broker_sequence)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID,
		record.CiphertextBytes, record.CiphertextDigest[:], record.ExpiresAt.UnixMilli(), record.Sequence)
	if err != nil {
		return err
	}
	var bytes, expires, sequence int64
	var digest []byte
	err = tx.QueryRowContext(ctx, `SELECT ciphertext_bytes, ciphertext_digest, expires_at_ms, broker_sequence
		FROM main.relay_device_mailbox_v2_retire_intent
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`,
		scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID).
		Scan(&bytes, &digest, &expires, &sequence)
	if err != nil {
		return err
	}
	if bytes != record.CiphertextBytes || string(digest) != string(record.CiphertextDigest[:]) ||
		expires != record.ExpiresAt.UnixMilli() || sequence != int64(record.Sequence) {
		return ErrDeviceMailboxJournal
	}
	return nil
}

// FinishDeviceEnvelopeV2Retirement follows a fresh broker absence check. The
// exact retirement intent is required. An acknowledged packet retains its
// compact reservation and original sequence until expiry so an exact retry
// still returns the prior result without touching the broker.
func FinishDeviceEnvelopeV2Retirement(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	record DeviceMailboxRecord, now time.Time) error {
	if tx == nil || !scope.valid() {
		return ErrDeviceEnvelopeUnavailable
	}
	var bytes, expires, sequence int64
	var digest []byte
	err := tx.QueryRowContext(ctx, `SELECT ciphertext_bytes, ciphertext_digest, expires_at_ms, broker_sequence
		FROM main.relay_device_mailbox_v2_retire_intent
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`,
		scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID).
		Scan(&bytes, &digest, &expires, &sequence)
	if err != nil {
		return err
	}
	if bytes != record.CiphertextBytes || string(digest) != string(record.CiphertextDigest[:]) ||
		expires != record.ExpiresAt.UnixMilli() || sequence != int64(record.Sequence) {
		return ErrDeviceMailboxJournal
	}
	current, err := lookupDeviceEnvelope(ctx, tx, scope, DeviceEnvelopeAddress{DeviceEnvelopeKey: record.DeviceEnvelopeKey})
	if err != nil || current != record {
		return errors.Join(ErrDeviceMailboxJournal, err)
	}
	if record.ExpiresAt.After(now) {
		var acknowledged, released bool
		err := tx.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM relay_device_mailbox_ack WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?),
			EXISTS (SELECT 1 FROM relay_device_mailbox_released WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?)`,
			scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID,
			scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID).
			Scan(&acknowledged, &released)
		if err != nil || !acknowledged || !released {
			return errors.Join(ErrDeviceMailboxJournal, err)
		}
	}
	if err := RecordDeviceEnvelopeV2Retirement(ctx, tx, scope, record.DeviceEnvelopeKey); err != nil {
		return err
	}
	args := []any{scope.RelayID, scope.GenerationID, record.SenderID, record.SenderDeviceID, record.EnvelopeID}
	_, err = tx.ExecContext(ctx, `DELETE FROM main.relay_device_mailbox_broker_slots_v2
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`, args...)
	if err != nil {
		return err
	}
	if !record.ExpiresAt.After(now) {
		for _, table := range []string{"relay_device_mailbox_released", "relay_device_mailbox_ack", "relay_device_mailbox"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM main.`+table+
				` WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`, args...); err != nil {
				return err
			}
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM main.relay_device_mailbox_v2_retire_intent
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`, args...)
	return err
}

// AdvanceDeviceEnvelopeV2Floor compacts only IDs whose maximum legal expiry
// has passed. A wall-clock rollback thereafter cannot admit them: the durable
// floor remains at the highest compacted issue millisecond.
func AdvanceDeviceEnvelopeV2Floor(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	senderID, senderDeviceID string, now time.Time) (int64, error) {
	if tx == nil || !scope.valid() || !validGrantID(senderID) || !validGrantID(senderDeviceID) {
		return 0, ErrDeviceEnvelopeUnavailable
	}
	cutoff := now.UnixMilli() - DeviceEnvelopeV2ReplayHorizon.Milliseconds()
	var floor int64
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(issued_at_ms), 0)
		FROM main.relay_device_mailbox_v2_retired
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND issued_at_ms <= ?`,
		scope.RelayID, scope.GenerationID, senderID, senderDeviceID, cutoff).Scan(&floor)
	if err != nil || floor == 0 {
		return floor, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_device_mailbox_v2_replay_floor
		(relay_id, generation_id, sender_id, sender_device_id, issued_floor_ms)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(relay_id, generation_id, sender_id, sender_device_id)
		DO UPDATE SET issued_floor_ms = max(issued_floor_ms, excluded.issued_floor_ms)`,
		scope.RelayID, scope.GenerationID, senderID, senderDeviceID, floor)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM main.relay_device_mailbox_v2_retired
		WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND issued_at_ms <= ?`,
		scope.RelayID, scope.GenerationID, senderID, senderDeviceID, floor)
	return floor, err
}

// CompactOneDeviceEnvelopeV2Floor advances one sender-device floor per
// maintenance pass. A transaction makes deleting exact tombstones conditional
// on first persisting the corresponding monotonic floor.
func CompactOneDeviceEnvelopeV2Floor(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	now time.Time) (bool, error) {
	if db == nil || !scope.valid() || now.UnixMilli() <= 0 {
		return false, ErrDeviceEnvelopeUnavailable
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	cutoff := now.UnixMilli() - DeviceEnvelopeV2ReplayHorizon.Milliseconds()
	var senderID, senderDeviceID string
	err = tx.QueryRowContext(ctx, `SELECT sender_id, sender_device_id
		FROM main.relay_device_mailbox_v2_retired
		WHERE relay_id = ? AND generation_id = ? AND issued_at_ms <= ?
		ORDER BY issued_at_ms, sender_id, sender_device_id LIMIT 1`,
		scope.RelayID, scope.GenerationID, cutoff).Scan(&senderID, &senderDeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	floor, err := AdvanceDeviceEnvelopeV2Floor(ctx, tx, scope, senderID, senderDeviceID, now)
	if err != nil || floor == 0 {
		return false, errors.Join(ErrDeviceMailboxJournal, err)
	}
	return true, tx.Commit()
}
