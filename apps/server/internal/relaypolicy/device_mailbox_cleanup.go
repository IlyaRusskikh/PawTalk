package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
)

// DeviceMailboxCleanupBroker addresses one immutable broker record. Delete
// must refuse a sequence belonging to a different key. ConfirmAbsent verifies
// that no payload remains and that a stale or unsettled publish for this
// exact reservation cannot later recreate it. A point-in-time lookup is
// insufficient. A zero expected sequence means acceptance was never observed.
type DeviceMailboxCleanupBroker interface {
	Lookup(ctx context.Context, key string) (*BrokerFriendRequest, error)
	Delete(ctx context.Context, key string, sequence uint64) error
	ConfirmAbsent(ctx context.Context, key string, expected BrokerFriendRequest) error
}

type DeviceMailboxV2RetirementBroker interface {
	DeviceMailboxCleanupBroker
	RetireTerminalV2(ctx context.Context, key string, expected BrokerFriendRequest) error
}

const maxDeviceMailboxCleanupBatch = 64

type mailboxCleanupPosition struct {
	DeviceEnvelopeKey
	expiresAtMS int64
}

// DeviceMailboxCleanupSweep advances through a Relay generation even when
// individual records cannot be cleaned. The zero value is ready to use.
type DeviceMailboxCleanupSweep struct {
	mu    sync.Mutex
	scope FriendCodeScope
	after mailboxCleanupPosition
	end   mailboxCleanupPosition
}

// ReconcileDeviceMailbox releases charges only after confirmed broker absence.
// The caller holds the current authority for the generation for the batch.
// No SQLite transaction remains open during broker I/O.
func ReconcileDeviceMailbox(ctx context.Context, db *sql.DB, broker DeviceMailboxCleanupBroker,
	scope FriendCodeScope, now time.Time, batch int) (int, error) {
	var sweep DeviceMailboxCleanupSweep
	return sweep.Reconcile(ctx, db, broker, scope, now, batch)
}

// Reconcile processes at most one bounded batch and wraps to the start on the
// next call after a sweep reaches the end.
func (sweep *DeviceMailboxCleanupSweep) Reconcile(ctx context.Context, db *sql.DB, broker DeviceMailboxCleanupBroker,
	scope FriendCodeScope, now time.Time, batch int) (int, error) {
	if db == nil || broker == nil || !scope.valid() || now.UnixMilli() <= 0 || batch < 1 || batch > maxDeviceMailboxCleanupBatch {
		return 0, ErrDeviceEnvelopeUnavailable
	}
	sweep.mu.Lock()
	defer sweep.mu.Unlock()
	if sweep.scope != scope {
		sweep.scope = scope
		sweep.after = mailboxCleanupPosition{}
		sweep.end = mailboxCleanupPosition{}
	}
	if sweep.end.expiresAtMS == 0 {
		err := db.QueryRowContext(ctx, `
			SELECT sender_id, sender_device_id, envelope_id, expires_at_ms
			  FROM relay_device_mailbox
			 WHERE relay_id = ? AND generation_id = ?
			 ORDER BY expires_at_ms DESC, sender_id DESC, sender_device_id DESC, envelope_id DESC
			 LIMIT 1`, scope.RelayID, scope.GenerationID).
			Scan(&sweep.end.SenderID, &sweep.end.SenderDeviceID, &sweep.end.EnvelopeID, &sweep.end.expiresAtMS)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
	}
	candidates, err := mailboxCleanupCandidates(ctx, db, scope, now, sweep.after, sweep.end, batch)
	if err != nil {
		return 0, err
	}
	if len(candidates) == 0 {
		sweep.after = mailboxCleanupPosition{}
		sweep.end = mailboxCleanupPosition{}
		return 0, nil
	}
	var completed int
	var failures []error
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		changed, err := reconcileMailboxRecord(ctx, db, broker, scope, now, candidate.DeviceEnvelopeKey)
		sweep.after = candidate
		if err != nil {
			failures = append(failures, err)
		}
		if changed {
			completed++
		}
	}
	return completed, errors.Join(failures...)
}

func mailboxCleanupCandidates(ctx context.Context, db *sql.DB, scope FriendCodeScope, now time.Time,
	after, end mailboxCleanupPosition, batch int) ([]mailboxCleanupPosition, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT m.sender_id, m.sender_device_id, m.envelope_id, m.expires_at_ms
		  FROM relay_device_mailbox AS m
		  LEFT JOIN relay_device_mailbox_ack AS a
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		  LEFT JOIN relay_device_mailbox_released AS d
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		  LEFT JOIN relay_device_mailbox_broker_slots AS s
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		  LEFT JOIN relay_device_mailbox_broker_slots_v2 AS s2
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		  LEFT JOIN relay_device_mailbox_v2_retired AS v
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		  LEFT JOIN relay_device_mailbox_v2_retire_intent AS i
		    USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		 WHERE m.relay_id = ? AND m.generation_id = ?
		   AND (m.expires_at_ms <= ? OR (a.envelope_id IS NOT NULL AND d.envelope_id IS NULL)
		        OR (i.envelope_id IS NOT NULL)
		        OR (s2.envelope_id IS NOT NULL AND d.envelope_id IS NOT NULL AND v.envelope_id IS NULL
		            AND (substr(m.envelope_id, 1, 12) = ? OR substr(m.envelope_id, 1, 16) = ?)))
		   AND (m.expires_at_ms, m.sender_id, m.sender_device_id, m.envelope_id) > (?, ?, ?, ?)
		   AND (m.expires_at_ms, m.sender_id, m.sender_device_id, m.envelope_id) <= (?, ?, ?, ?)
		 ORDER BY m.expires_at_ms, m.sender_id, m.sender_device_id, m.envelope_id
		 LIMIT ?`, scope.RelayID, scope.GenerationID, now.UnixMilli(), DeviceEnvelopeV2Prefix, OwnDeviceEnvelopePrefix+DeviceEnvelopeV2Prefix,
		after.expiresAtMS, after.SenderID, after.SenderDeviceID, after.EnvelopeID,
		end.expiresAtMS, end.SenderID, end.SenderDeviceID, end.EnvelopeID, batch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	candidates := make([]mailboxCleanupPosition, 0, batch)
	for rows.Next() {
		var candidate mailboxCleanupPosition
		if err := rows.Scan(&candidate.SenderID, &candidate.SenderDeviceID, &candidate.EnvelopeID, &candidate.expiresAtMS); err != nil {
			return nil, err
		}
		candidates = append(candidates, candidate)
	}
	return candidates, rows.Err()
}

func reconcileMailboxRecord(ctx context.Context, db *sql.DB, broker DeviceMailboxCleanupBroker,
	scope FriendCodeScope, now time.Time, key DeviceEnvelopeKey) (bool, error) {
	wire := strings.TrimPrefix(key.EnvelopeID, OwnDeviceEnvelopePrefix)
	if _, v2 := ParseDeviceEnvelopeV2ID(wire); v2 {
		retiring, ok := broker.(DeviceMailboxV2RetirementBroker)
		if !ok {
			return false, ErrDeviceEnvelopeUnavailable
		}
		return reconcileV2MailboxRecord(ctx, db, retiring, scope, now, key)
	}
	row, eligible, err := loadMailboxCleanupRecord(ctx, db, scope, now, key)
	if err != nil || !eligible {
		return false, err
	}
	if err := ensureMailboxBrokerAbsence(ctx, broker, scope, row); err != nil {
		return false, err
	}
	return finishMailboxCleanup(ctx, db, scope, now, row)
}

func loadMailboxCleanupRecord(ctx context.Context, db *sql.DB, scope FriendCodeScope, now time.Time,
	key DeviceEnvelopeKey) (DeviceMailboxRecord, bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return DeviceMailboxRecord{}, false, err
	}
	defer tx.Rollback()
	row, eligible, err := mailboxCleanupRecord(ctx, tx, scope, now, key)
	if err != nil || !eligible {
		return row, eligible, err
	}
	return row, eligible, tx.Commit()
}

func mailboxCleanupRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	key DeviceEnvelopeKey) (DeviceMailboxRecord, bool, error) {
	row, err := lookupDeviceEnvelope(ctx, tx, scope, DeviceEnvelopeAddress{DeviceEnvelopeKey: key})
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceMailboxRecord{}, false, nil
	}
	if err != nil {
		return DeviceMailboxRecord{}, false, err
	}
	if !row.ExpiresAt.After(now) {
		return row, true, nil
	}
	var acknowledged, released bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM relay_device_mailbox_ack
		 WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?),
		       EXISTS (SELECT 1 FROM relay_device_mailbox_released
		 WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?)`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID).Scan(&acknowledged, &released)
	if err != nil {
		return row, false, err
	}
	if acknowledged && row.Sequence == 0 || released && !acknowledged {
		return row, false, ErrDeviceMailboxJournal
	}
	return row, acknowledged && !released, nil
}

func ensureMailboxBrokerAbsence(ctx context.Context, broker DeviceMailboxCleanupBroker, scope FriendCodeScope,
	row DeviceMailboxRecord) error {
	key := deviceEnvelopeBrokerKey(scope, row.DeviceEnvelopeKey)
	return ensureRelayBrokerAbsence(ctx, broker, key, BrokerFriendRequest{
		Sequence: row.Sequence, CiphertextBytes: row.CiphertextBytes, CiphertextDigest: row.CiphertextDigest, ExpiresAt: row.ExpiresAt,
	}, ErrDeviceEnvelopeBrokerConflict, ErrDeviceEnvelopeBrokerPending)
}

func ensureRelayBrokerAbsence(ctx context.Context, broker DeviceMailboxCleanupBroker, key string,
	expected BrokerFriendRequest, conflict, pending error) error {
	stored, err := broker.Lookup(ctx, key)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if stored != nil {
		if stored.Sequence == 0 || stored.Sequence > math.MaxInt64 ||
			(expected.Sequence != 0 && stored.Sequence != expected.Sequence) || stored.CiphertextBytes != expected.CiphertextBytes ||
			stored.CiphertextDigest != expected.CiphertextDigest || !stored.ExpiresAt.Equal(expected.ExpiresAt) {
			return conflict
		}
		expected.Sequence = stored.Sequence
		deleteErr := broker.Delete(ctx, key, stored.Sequence)
		remaining, verifyErr := broker.Lookup(ctx, key)
		if verifyErr != nil || remaining != nil || ctx.Err() != nil {
			return errors.Join(pending, deleteErr, verifyErr, ctx.Err())
		}
	}
	if err := broker.ConfirmAbsent(ctx, key, expected); err != nil {
		return errors.Join(pending, err)
	}
	return ctx.Err()
}

func finishMailboxCleanup(ctx context.Context, db *sql.DB, scope FriendCodeScope, now time.Time,
	row DeviceMailboxRecord) (bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	current, eligible, err := mailboxCleanupRecord(ctx, tx, scope, now, row.DeviceEnvelopeKey)
	if err != nil || !eligible {
		return false, err
	}
	if current != row {
		return false, ErrDeviceMailboxJournal
	}
	args := []any{scope.RelayID, scope.GenerationID, row.SenderID, row.SenderDeviceID, row.EnvelopeID}
	if row.ExpiresAt.After(now) {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO relay_device_mailbox_released
			 (relay_id, generation_id, sender_id, sender_device_id, envelope_id) VALUES (?, ?, ?, ?, ?)`, args...)
		if err != nil {
			return false, err
		}
	} else {
		for _, table := range []string{"relay_device_mailbox_released", "relay_device_mailbox_ack", "relay_device_mailbox"} {
			_, err := tx.ExecContext(ctx, `DELETE FROM `+table+
				` WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`, args...)
			if err != nil {
				return false, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
