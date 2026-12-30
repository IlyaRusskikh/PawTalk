package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

const maxOpaqueFriendCleanupBatch = 64

// The cursor advances past failures, so one ambiguous broker deletion cannot
// starve other objects. All candidates are still retained for a later pass.
type OpaqueFriendCleanupSweep struct {
	mu                 sync.Mutex
	scope              FriendCodeScope
	afterKind, afterID string
}

func (sweep *OpaqueFriendCleanupSweep) Reconcile(ctx context.Context, db *sql.DB,
	broker DeviceMailboxCleanupBroker, scope FriendCodeScope, now time.Time, batch int) (int, error) {
	return sweep.ReconcileChecked(ctx, db, broker, scope, now, batch, nil)
}

// check runs in the release writer after insertion, immediately before commit.
// A Host caller must pass the same observation held across broker fencing.
func (sweep *OpaqueFriendCleanupSweep) ReconcileChecked(ctx context.Context, db *sql.DB,
	broker DeviceMailboxCleanupBroker, scope FriendCodeScope, now time.Time, batch int,
	check func(context.Context, *sql.Tx) error) (int, error) {
	if sweep == nil || db == nil || broker == nil || !scope.valid() || now.UnixMilli() <= 0 ||
		batch < 1 || batch > maxOpaqueFriendCleanupBatch {
		return 0, ErrOpaqueFriendDenied
	}
	sweep.mu.Lock()
	defer sweep.mu.Unlock()
	if sweep.scope != scope {
		sweep.scope = scope
		sweep.afterKind, sweep.afterID = "", ""
	}
	rows, err := db.QueryContext(ctx, `SELECT kind,event_id FROM (
		SELECT 'e' AS kind,e.event_id FROM main.relay_friend_opaque_events AS e
		LEFT JOIN main.relay_friend_opaque_event_released AS r USING (relay_id,generation_id,event_id)
		WHERE e.relay_id=? AND e.generation_id=? AND r.event_id IS NULL
			AND (e.expires_at_ms<=? OR (e.acknowledged=1 AND EXISTS (
				SELECT 1 FROM main.relay_friend_opaque_receipts AS a
				WHERE a.relay_id=e.relay_id AND a.generation_id=e.generation_id
					AND a.event_id=e.event_id AND a.acknowledged=1)))
		UNION ALL
		SELECT 'r' AS kind,e.event_id FROM main.relay_friend_opaque_receipts AS e
		LEFT JOIN main.relay_friend_opaque_receipt_released AS r USING (relay_id,generation_id,event_id)
		WHERE e.relay_id=? AND e.generation_id=? AND r.event_id IS NULL
			AND (e.expires_at_ms<=? OR e.acknowledged=1)
	) WHERE (kind,event_id)>(?,?) ORDER BY kind,event_id LIMIT ?`,
		scope.RelayID, scope.GenerationID, now.UnixMilli(),
		scope.RelayID, scope.GenerationID, now.UnixMilli(),
		sweep.afterKind, sweep.afterID, batch)
	if err != nil {
		return 0, err
	}
	type candidate struct{ kind, id string }
	candidates := make([]candidate, 0, batch)
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.kind, &item.id); err != nil {
			rows.Close()
			return 0, err
		}
		candidates = append(candidates, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	if len(candidates) == 0 {
		sweep.afterKind, sweep.afterID = "", ""
		return 0, nil
	}
	var completed int
	var failures []error
	for _, item := range candidates {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		var changed bool
		if item.kind == "e" {
			changed, err = reconcileOpaqueFriendPrototypeEvent(ctx, db, broker, scope, now, item.id, check)
		} else {
			changed, err = reconcileOpaqueFriendReceipt(ctx, db, broker, scope, now, item.id, check)
		}
		sweep.afterKind, sweep.afterID = item.kind, item.id
		if changed {
			completed++
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return completed, errors.Join(failures...)
}

// Opaque cleanup reuses the broker's immutable terminal marker contract. A
// transport ACK or expired timestamp alone never releases a reservation.
// The caller must hold current generation authority; these policy functions
// do not expose a running cleanup route.
func ReconcileOpaqueFriendPrototypeEvent(ctx context.Context, db *sql.DB,
	broker DeviceMailboxCleanupBroker, scope FriendCodeScope, now time.Time,
	eventID string) (bool, error) {
	return reconcileOpaqueFriendPrototypeEvent(ctx, db, broker, scope, now, eventID, nil)
}

func reconcileOpaqueFriendPrototypeEvent(ctx context.Context, db *sql.DB,
	broker DeviceMailboxCleanupBroker, scope FriendCodeScope, now time.Time,
	eventID string, check func(context.Context, *sql.Tx) error) (bool, error) {
	if db == nil || broker == nil || !scope.valid() || now.UnixMilli() <= 0 || !validGrantID(eventID) {
		return false, ErrOpaqueFriendDenied
	}
	row, eligible, err := loadOpaqueEventCleanup(ctx, db, scope, now, eventID)
	if err != nil || !eligible {
		return false, err
	}
	key, err := OpaqueFriendPrototypeBrokerKey(scope, eventID)
	if err != nil {
		return false, err
	}
	if err := ensureRelayBrokerAbsence(ctx, broker, key, BrokerFriendRequest{
		Sequence: row.Sequence, CiphertextBytes: row.CiphertextBytes,
		CiphertextDigest: row.Digest, ExpiresAt: row.ExpiresAt,
	}, ErrOpaqueFriendConflict, ErrOpaqueFriendJournal); err != nil {
		return false, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	current, eligible, err := opaqueEventCleanupRecord(ctx, tx, scope, now, eventID)
	if err != nil || !eligible {
		return false, err
	}
	if current != row {
		return false, ErrOpaqueFriendJournal
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_opaque_event_released
		(relay_id,generation_id,event_id,released_at_ms) VALUES (?,?,?,?)`,
		scope.RelayID, scope.GenerationID, eventID, now.UnixMilli())
	if err != nil {
		return false, err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return false, ErrOpaqueFriendJournal
	}
	if check != nil {
		if err := check(ctx, tx); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func loadOpaqueEventCleanup(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	now time.Time, eventID string) (OpaqueFriendRecord, bool, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return OpaqueFriendRecord{}, false, err
	}
	defer tx.Rollback()
	row, eligible, err := opaqueEventCleanupRecord(ctx, tx, scope, now, eventID)
	if err != nil || !eligible {
		return row, eligible, err
	}
	return row, true, tx.Commit()
}

func opaqueEventCleanupRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, eventID string) (OpaqueFriendRecord, bool, error) {
	row, err := readOpaqueFriendRecord(ctx, tx, scope, eventID)
	if errors.Is(err, sql.ErrNoRows) {
		return OpaqueFriendRecord{}, false, nil
	}
	if err != nil || row.Released {
		return row, false, err
	}
	if !row.ExpiresAt.After(now) {
		return row, true, nil
	}
	if !row.Acknowledged || row.Sequence == 0 {
		return row, false, nil
	}
	var receiptAck bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_friend_opaque_receipts
		WHERE relay_id=? AND generation_id=? AND event_id=? AND acknowledged=1)`,
		scope.RelayID, scope.GenerationID, eventID).Scan(&receiptAck); err != nil {
		return row, false, err
	}
	return row, receiptAck, nil
}

func ReconcileOpaqueFriendReceipt(ctx context.Context, db *sql.DB,
	broker DeviceMailboxCleanupBroker, scope FriendCodeScope, now time.Time,
	eventID string) (bool, error) {
	return reconcileOpaqueFriendReceipt(ctx, db, broker, scope, now, eventID, nil)
}

func reconcileOpaqueFriendReceipt(ctx context.Context, db *sql.DB,
	broker DeviceMailboxCleanupBroker, scope FriendCodeScope, now time.Time,
	eventID string, check func(context.Context, *sql.Tx) error) (bool, error) {
	if db == nil || broker == nil || !scope.valid() || now.UnixMilli() <= 0 || !validGrantID(eventID) {
		return false, ErrOpaqueFriendDenied
	}
	row, eligible, err := loadOpaqueReceiptCleanup(ctx, db, scope, now, eventID)
	if err != nil || !eligible {
		return false, err
	}
	key, err := OpaqueFriendReceiptBrokerKey(scope, row.ReceiptID)
	if err != nil {
		return false, err
	}
	if err := ensureRelayBrokerAbsence(ctx, broker, key, BrokerFriendRequest{
		Sequence: row.Sequence, CiphertextBytes: row.CiphertextBytes,
		CiphertextDigest: row.Digest, ExpiresAt: row.ExpiresAt,
	}, ErrOpaqueFriendConflict, ErrOpaqueFriendJournal); err != nil {
		return false, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	current, eligible, err := opaqueReceiptCleanupRecord(ctx, tx, scope, now, eventID)
	if err != nil || !eligible {
		return false, err
	}
	if current != row {
		return false, ErrOpaqueFriendJournal
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_opaque_receipt_released
		(relay_id,generation_id,event_id,released_at_ms) VALUES (?,?,?,?)`,
		scope.RelayID, scope.GenerationID, eventID, now.UnixMilli())
	if err != nil {
		return false, err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return false, ErrOpaqueFriendJournal
	}
	if check != nil {
		if err := check(ctx, tx); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func loadOpaqueReceiptCleanup(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	now time.Time, eventID string) (OpaqueFriendReceiptRecord, bool, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return OpaqueFriendReceiptRecord{}, false, err
	}
	defer tx.Rollback()
	row, eligible, err := opaqueReceiptCleanupRecord(ctx, tx, scope, now, eventID)
	if err != nil || !eligible {
		return row, eligible, err
	}
	return row, true, tx.Commit()
}

func opaqueReceiptCleanupRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, eventID string) (OpaqueFriendReceiptRecord, bool, error) {
	row, err := readOpaqueFriendReceipt(ctx, tx, scope, eventID)
	if errors.Is(err, sql.ErrNoRows) {
		return OpaqueFriendReceiptRecord{}, false, nil
	}
	if err != nil || row.Released {
		return row, false, err
	}
	return row, !row.ExpiresAt.After(now) || row.Acknowledged, nil
}
