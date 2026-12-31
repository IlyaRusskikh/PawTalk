package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type deviceMailboxV2CleanupState struct {
	record       DeviceMailboxRecord
	acknowledged bool
	released     bool
	physicalSlot bool
	retired      bool
	intent       bool
}

func loadDeviceMailboxV2CleanupState(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	key DeviceEnvelopeKey) (deviceMailboxV2CleanupState, bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return deviceMailboxV2CleanupState{}, false, err
	}
	defer tx.Rollback()
	var state deviceMailboxV2CleanupState
	state.record, err = lookupDeviceEnvelope(ctx, tx, scope, DeviceEnvelopeAddress{DeviceEnvelopeKey: key})
	if errors.Is(err, sql.ErrNoRows) {
		return state, false, nil
	}
	if err != nil {
		return state, false, err
	}
	args := []any{scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID}
	repeated := make([]any, 0, 5*len(args))
	for range 5 {
		repeated = append(repeated, args...)
	}
	err = tx.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM relay_device_mailbox_ack WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND envelope_id=?),
		EXISTS (SELECT 1 FROM relay_device_mailbox_released WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND envelope_id=?),
		EXISTS (SELECT 1 FROM relay_device_mailbox_broker_slots_v2 WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND envelope_id=?),
		EXISTS (SELECT 1 FROM relay_device_mailbox_v2_retired WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND envelope_id=?),
		EXISTS (SELECT 1 FROM relay_device_mailbox_v2_retire_intent WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND envelope_id=?)`,
		repeated...).Scan(
		&state.acknowledged, &state.released, &state.physicalSlot, &state.retired, &state.intent)
	if err != nil {
		return state, false, err
	}
	if state.released && !state.acknowledged || state.retired == state.physicalSlot || state.intent && (state.retired || !state.physicalSlot) {
		return state, false, ErrDeviceMailboxJournal
	}
	return state, true, tx.Commit()
}

func reconcileV2MailboxRecord(ctx context.Context, db *sql.DB, broker DeviceMailboxV2RetirementBroker,
	scope FriendCodeScope, now time.Time, key DeviceEnvelopeKey) (bool, error) {
	state, found, err := loadDeviceMailboxV2CleanupState(ctx, db, scope, key)
	if err != nil || !found {
		return false, err
	}
	row := state.record
	if state.intent {
		if err := deviceMailboxV2Tx(ctx, db, func(tx *sql.Tx) error {
			return PrepareDeviceEnvelopeV2Retirement(ctx, tx, scope, row, now)
		}); err != nil {
			return false, err
		}
	}
	if state.retired {
		if row.ExpiresAt.After(now) {
			return false, nil
		}
		return expirePhysicallyRetiredV2(ctx, db, scope, row)
	}
	if !state.intent {
		if row.ExpiresAt.After(now) && !state.acknowledged {
			return false, nil
		}
		if err := ensureMailboxBrokerAbsence(ctx, broker, scope, row); err != nil {
			return false, err
		}
		if row.ExpiresAt.After(now) && !state.released {
			if _, err := finishMailboxCleanup(ctx, db, scope, now, row); err != nil {
				return false, err
			}
		}
		if err := deviceMailboxV2Tx(ctx, db, func(tx *sql.Tx) error {
			return PrepareDeviceEnvelopeV2Retirement(ctx, tx, scope, row, now)
		}); err != nil {
			return false, err
		}
	}
	brokerKey := deviceEnvelopeBrokerKey(scope, key)
	if err := broker.RetireTerminalV2(ctx, brokerKey, BrokerFriendRequest{
		Sequence: row.Sequence, CiphertextBytes: row.CiphertextBytes,
		CiphertextDigest: row.CiphertextDigest, ExpiresAt: row.ExpiresAt,
	}); err != nil {
		if !errors.Is(err, ErrDeviceEnvelopeBrokerMissing) {
			return false, err
		}
		// Only a previously committed exact intent may turn an already missing
		// terminal marker into a successful recovery path.
		latest, current, err := loadDeviceMailboxV2CleanupState(ctx, db, scope, key)
		if err != nil || !current || !latest.intent {
			return false, errors.Join(ErrDeviceMailboxJournal, err)
		}
		stored, err := broker.Lookup(ctx, brokerKey)
		if err != nil || stored != nil {
			return false, errors.Join(ErrDeviceEnvelopeBrokerPending, err)
		}
	}
	if err := deviceMailboxV2Tx(ctx, db, func(tx *sql.Tx) error {
		return FinishDeviceEnvelopeV2Retirement(ctx, tx, scope, row, now)
	}); err != nil {
		return false, err
	}
	return true, nil
}

func expirePhysicallyRetiredV2(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	row DeviceMailboxRecord) (bool, error) {
	err := deviceMailboxV2Tx(ctx, db, func(tx *sql.Tx) error {
		current, err := lookupDeviceEnvelope(ctx, tx, scope, DeviceEnvelopeAddress{DeviceEnvelopeKey: row.DeviceEnvelopeKey})
		if err != nil || current != row {
			return errors.Join(ErrDeviceMailboxJournal, err)
		}
		args := []any{scope.RelayID, scope.GenerationID, row.SenderID, row.SenderDeviceID, row.EnvelopeID}
		for _, table := range []string{"relay_device_mailbox_released", "relay_device_mailbox_ack", "relay_device_mailbox"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM main.`+table+
				` WHERE relay_id=? AND generation_id=? AND sender_id=? AND sender_device_id=? AND envelope_id=?`, args...); err != nil {
				return err
			}
		}
		return nil
	})
	return err == nil, err
}

func deviceMailboxV2Tx(ctx context.Context, db *sql.DB, apply func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := apply(tx); err != nil {
		return err
	}
	return tx.Commit()
}
