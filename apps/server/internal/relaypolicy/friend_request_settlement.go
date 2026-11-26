package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

const FriendRequestSettlementTable = "relay_friend_request_settlements"

const maxFriendRequestCleanupBatch = 64

type friendRequestSettlement struct {
	acknowledged bool
	released     bool
}

func (settlement friendRequestSettlement) terminal() bool {
	return settlement.acknowledged || settlement.released
}

func readFriendRequestSettlement(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	key FriendRequestInboxKey) (friendRequestSettlement, error) {
	present, err := friendRequestTrackingTablePresent(ctx, tx, FriendRequestSettlementTable)
	if err != nil || !present {
		return friendRequestSettlement{}, err
	}
	var row friendRequestSettlement
	err = tx.QueryRowContext(ctx, `
		SELECT acknowledged, released FROM main.relay_friend_request_settlements
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?`,
		scope.RelayID, scope.GenerationID, key.RequesterID, key.RequestID).Scan(&row.acknowledged, &row.released)
	if errors.Is(err, sql.ErrNoRows) {
		return friendRequestSettlement{}, nil
	}
	if err == nil && !row.terminal() {
		return friendRequestSettlement{}, ErrFriendRequestJournal
	}
	return row, err
}

// AcknowledgeFriendRequest ends delivery through this relay for one addressed
// request. The caller authenticates the recipient device and commits before
// responding. This is not an end-to-end delivery receipt to the sender.
func AcknowledgeFriendRequest(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	target FriendRequestDeliveryTarget, grantID string, digest [32]byte) (time.Time, error) {
	row, err := readPublishedAddressedFriendRequest(ctx, tx, scope, now, target, grantID)
	if err != nil {
		return time.Time{}, err
	}
	if row.digest != digest || (row.settlement.released && !row.settlement.acknowledged) {
		return time.Time{}, ErrFriendRequestDeliveryDenied
	}
	expires := time.UnixMilli(row.expiresMS)
	if row.settlement.acknowledged {
		return expires, nil
	}
	present, err := friendRequestTrackingTablePresent(ctx, tx, FriendRequestSettlementTable)
	if err != nil {
		return time.Time{}, err
	}
	if !present {
		return time.Time{}, ErrFriendRequestJournal
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_friend_request_settlements
			(relay_id,generation_id,requester_id,request_id,acknowledged,released) VALUES (?,?,?,?,1,0)`,
		scope.RelayID, scope.GenerationID, target.RequesterID, target.RequestID)
	if err != nil {
		return time.Time{}, err
	}
	return expires, nil
}

func friendRequestCleanupRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	key FriendRequestInboxKey) (friendRequestPublication, bool, error) {
	present, err := friendRequestTrackingTablePresent(ctx, tx, FriendRequestSettlementTable)
	if err != nil {
		return friendRequestPublication{}, false, err
	}
	if !present {
		return friendRequestPublication{}, false, nil
	}
	var exists bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM main.relay_friend_request_addresses
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?)`,
		scope.RelayID, scope.GenerationID, key.RequesterID, key.RequestID).Scan(&exists)
	if err != nil || !exists {
		return friendRequestPublication{}, false, err
	}
	row, err := readFriendRequestPublicationRecord(ctx, tx, scope, key.RequesterID, key.RequestID, "")
	if err != nil {
		return friendRequestPublication{}, false, err
	}
	eligible := !row.settlement.released && (row.settlement.acknowledged || row.expiresMS <= now.UnixMilli())
	return row, eligible, nil
}

// ReconcileFriendRequest removes only the immutable addressed broker record
// after settlement or TTL and releases quota only after confirmed absence.
// The caller holds generation authority and serializes broker effects against
// publication. No SQLite transaction remains open during broker calls.
func ReconcileFriendRequest(ctx context.Context, db *sql.DB, broker DeviceMailboxCleanupBroker,
	scope FriendCodeScope, now time.Time, key FriendRequestInboxKey) (bool, error) {
	if db == nil || broker == nil || !scope.valid() || now.UnixMilli() <= 0 ||
		!validGrantID(key.RequesterID) || !validGrantID(key.RequestID) {
		return false, ErrFriendCodeUnavailable
	}
	row, eligible, err := loadFriendRequestCleanupRecord(ctx, db, scope, now, key)
	if err != nil || !eligible {
		return false, err
	}
	brokerKey := friendRequestBrokerKey(scope, key.RequesterID, key.RequestID)
	expected := BrokerFriendRequest{
		Sequence: uint64(row.sequence), CiphertextBytes: row.size, CiphertextDigest: row.digest, ExpiresAt: time.UnixMilli(row.expiresMS),
	}
	if err := ensureRelayBrokerAbsence(ctx, broker, brokerKey, expected,
		ErrFriendRequestBrokerConflict, ErrFriendRequestBrokerPending); err != nil {
		return false, err
	}
	return finishFriendRequestCleanup(ctx, db, scope, now, key, row)
}

func loadFriendRequestCleanupRecord(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	now time.Time, key FriendRequestInboxKey) (friendRequestPublication, bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return friendRequestPublication{}, false, err
	}
	defer tx.Rollback()
	row, eligible, err := friendRequestCleanupRecord(ctx, tx, scope, now, key)
	if err != nil || !eligible {
		return row, eligible, err
	}
	return row, true, tx.Commit()
}

func finishFriendRequestCleanup(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	now time.Time, key FriendRequestInboxKey, expected friendRequestPublication) (bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	current, eligible, err := friendRequestCleanupRecord(ctx, tx, scope, now, key)
	if err != nil || !eligible {
		return false, err
	}
	if current != expected {
		return false, ErrFriendRequestJournal
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_friend_request_settlements
			(relay_id,generation_id,requester_id,request_id,acknowledged,released)
		VALUES (?,?,?,?,?,1)
		ON CONFLICT(relay_id,generation_id,requester_id,request_id) DO UPDATE SET released=1`,
		scope.RelayID, scope.GenerationID, key.RequesterID, key.RequestID, current.settlement.acknowledged)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// FriendRequestCleanupSweep advances across bounded batches within a
// generation even if an individual broker record cannot be reconciled.
type FriendRequestCleanupSweep struct {
	mu    sync.Mutex
	scope FriendCodeScope
	after FriendRequestInboxKey
	end   FriendRequestInboxKey
}

func (sweep *FriendRequestCleanupSweep) Reconcile(ctx context.Context, db *sql.DB, broker DeviceMailboxCleanupBroker,
	scope FriendCodeScope, now time.Time, batch int) (int, error) {
	if db == nil || broker == nil || !scope.valid() || now.UnixMilli() <= 0 ||
		batch < 1 || batch > maxFriendRequestCleanupBatch {
		return 0, ErrFriendCodeUnavailable
	}
	sweep.mu.Lock()
	defer sweep.mu.Unlock()
	if scope != sweep.scope {
		sweep.scope = scope
		sweep.after, sweep.end = FriendRequestInboxKey{}, FriendRequestInboxKey{}
	}
	candidates, err := sweep.candidates(ctx, db, scope, now, batch)
	if err != nil {
		return 0, err
	}
	if len(candidates) == 0 {
		sweep.after, sweep.end = FriendRequestInboxKey{}, FriendRequestInboxKey{}
		return 0, nil
	}
	var completed int
	var failures []error
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		changed, err := ReconcileFriendRequest(ctx, db, broker, scope, now, candidate)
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

func (sweep *FriendRequestCleanupSweep) candidates(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	now time.Time, batch int) ([]FriendRequestInboxKey, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	present, err := friendRequestTrackingTablePresent(ctx, tx, FriendRequestSettlementTable)
	if err != nil || !present {
		return nil, err
	}
	if sweep.end == (FriendRequestInboxKey{}) {
		err := tx.QueryRowContext(ctx, `
			SELECT requester_id, request_id
			FROM main.relay_friend_request_addresses
			WHERE relay_id=? AND generation_id=?
			ORDER BY requester_id DESC, request_id DESC
			LIMIT 1`, scope.RelayID, scope.GenerationID).
			Scan(&sweep.end.RequesterID, &sweep.end.RequestID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT a.requester_id, a.request_id
		FROM main.relay_friend_request_addresses a
		JOIN main.relay_friend_code_uses u USING (relay_id,generation_id,requester_id,request_id)
		LEFT JOIN main.relay_friend_request_settlements s USING (relay_id,generation_id,requester_id,request_id)
		WHERE a.relay_id=? AND a.generation_id=?
		  AND COALESCE(s.released,0)=0
		  AND (u.expires_at_ms<=? OR s.acknowledged=1)
		  AND (a.requester_id,a.request_id)>(?,?)
		  AND (a.requester_id,a.request_id)<=(?,?)
		ORDER BY a.requester_id,a.request_id LIMIT ?`,
		scope.RelayID, scope.GenerationID, now.UnixMilli(),
		sweep.after.RequesterID, sweep.after.RequestID,
		sweep.end.RequesterID, sweep.end.RequestID, batch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	candidates := make([]FriendRequestInboxKey, 0, batch)
	for rows.Next() {
		var candidate FriendRequestInboxKey
		if err := rows.Scan(&candidate.RequesterID, &candidate.RequestID); err != nil {
			return nil, err
		}
		candidates = append(candidates, candidate)
	}
	return candidates, rows.Err()
}
