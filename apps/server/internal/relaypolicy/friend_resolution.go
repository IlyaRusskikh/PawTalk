package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"math"
	"sync"
	"time"
)

const FriendResolutionTable = "relay_friend_resolutions"

var ErrFriendResolutionUnavailable = errors.New("friend resolution unavailable")

// FriendResolutionRoute describes only the reverse path of a single
// acknowledged request. Its callers authenticate one of these exact endpoints
// and keep current roster authorization through the requested operation.
type FriendResolutionRoute struct {
	RequesterID, RequesterDeviceID, RequesterGrantID string
	ResponderID, ResponderDeviceID, ResponderGrantID string
	ExpiresAt                                        time.Time
}

type FriendResolutionRecord struct {
	Sequence        uint64
	CiphertextBytes int64
	Digest          [32]byte
	ExpiresAt       time.Time
	Acknowledged    bool
	Released        bool
}

func validFriendResolutionKey(tx *sql.Tx, scope FriendCodeScope, key FriendRequestInboxKey) bool {
	return tx != nil && scope.valid() && validGrantID(key.RequesterID) && validGrantID(key.RequestID)
}

func ReadFriendResolutionRoute(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	key FriendRequestInboxKey) (FriendResolutionRoute, error) {
	if !validFriendResolutionKey(tx, scope, key) || now.UnixMilli() <= 0 {
		return FriendResolutionRoute{}, ErrFriendResolutionUnavailable
	}
	row, err := readFriendRequestPublication(ctx, tx, scope, now.UnixMilli(), key.RequesterID, key.RequestID, "")
	if err != nil {
		return FriendResolutionRoute{}, err
	}
	if row.address == (FriendRequestAddress{}) || row.sequence <= 0 || !row.settlement.acknowledged {
		return FriendResolutionRoute{}, ErrFriendResolutionUnavailable
	}
	requesterExpiry, err := ActiveGrantExpiry(ctx, tx, now.UnixMilli(), key.RequesterID, row.address.RequesterGrantID)
	if err != nil {
		return FriendResolutionRoute{}, err
	}
	return FriendResolutionRoute{
		RequesterID: key.RequesterID, RequesterDeviceID: row.address.RequesterDeviceID, RequesterGrantID: row.address.RequesterGrantID,
		ResponderID: row.recipient, ResponderDeviceID: row.address.RecipientDeviceID, ResponderGrantID: row.grantID,
		ExpiresAt: time.UnixMilli(min(row.expiresMS, requesterExpiry)),
	}, nil
}

// ReadFriendResolutionRecord returns raw immutable broker expectations and
// local settlement state. This lookup does not authorize a handoff.
func ReadFriendResolutionRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	key FriendRequestInboxKey) (FriendResolutionRecord, error) {
	if !validFriendResolutionKey(tx, scope, key) {
		return FriendResolutionRecord{}, ErrFriendResolutionUnavailable
	}
	present, err := friendRequestTrackingTablePresent(ctx, tx, FriendResolutionTable)
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	if !present {
		return FriendResolutionRecord{}, ErrFriendRequestJournal
	}
	var record FriendResolutionRecord
	var sequence, expires int64
	var digest []byte
	err = tx.QueryRowContext(ctx, `
		SELECT broker_sequence,ciphertext_bytes,ciphertext_digest,expires_at_ms,acknowledged,released
		FROM main.relay_friend_resolutions WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?`,
		scope.RelayID, scope.GenerationID, key.RequesterID, key.RequestID).
		Scan(&sequence, &record.CiphertextBytes, &digest, &expires, &record.Acknowledged, &record.Released)
	if errors.Is(err, sql.ErrNoRows) {
		return FriendResolutionRecord{}, ErrFriendResolutionUnavailable
	}
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	if sequence < 0 || record.CiphertextBytes <= 0 || len(digest) != sha256.Size || expires <= 0 ||
		(record.Acknowledged && sequence == 0) {
		return FriendResolutionRecord{}, ErrFriendRequestJournal
	}
	record.Sequence = uint64(sequence)
	record.ExpiresAt = time.UnixMilli(expires)
	record.Digest = [sha256.Size]byte(digest)
	return record, nil
}

// ReserveFriendResolution is a metadata-only write in the caller's immediate
// transaction. A response consumes normal active request slots and bytes.
// Its retained slot is bounded by its unique retained original request row.
func ReserveFriendResolution(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	key FriendRequestInboxKey, limits FriendRequestQueueLimits, expiresAt time.Time, ciphertext []byte) (FriendResolutionRecord, bool, error) {
	return ReserveFriendResolutionChecked(ctx, tx, scope, now, key, limits, expiresAt, ciphertext, nil)
}

func ReserveFriendResolutionChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	key FriendRequestInboxKey, limits FriendRequestQueueLimits, expiresAt time.Time, ciphertext []byte,
	checkNew CheckNewGrantWork) (FriendResolutionRecord, bool, error) {
	size := int64(len(ciphertext))
	if size <= 0 || limits.MaxEnvelopeBytes <= 0 || limits.MaxReservations <= 0 || limits.MaxReservedBytes <= 0 {
		return FriendResolutionRecord{}, false, ErrFriendResolutionUnavailable
	}
	if size > limits.MaxEnvelopeBytes || size > limits.MaxReservedBytes {
		return FriendResolutionRecord{}, false, ErrFriendRequestQueueFull
	}
	route, err := ReadFriendResolutionRoute(ctx, tx, scope, now, key)
	if err != nil {
		return FriendResolutionRecord{}, false, err
	}
	expires := expiresAt.UnixMilli()
	if expires <= now.UnixMilli() || expires > route.ExpiresAt.UnixMilli() {
		return FriendResolutionRecord{}, false, ErrFriendResolutionUnavailable
	}
	desired := FriendResolutionRecord{CiphertextBytes: size, Digest: sha256.Sum256(ciphertext), ExpiresAt: time.UnixMilli(expires)}
	current, err := ReadFriendResolutionRecord(ctx, tx, scope, key)
	if err == nil {
		if current.CiphertextBytes != desired.CiphertextBytes || current.Digest != desired.Digest || !current.ExpiresAt.Equal(desired.ExpiresAt) {
			return FriendResolutionRecord{}, false, ErrFriendRequestConflict
		}
		return current, true, nil
	}
	if !errors.Is(err, ErrFriendResolutionUnavailable) {
		return FriendResolutionRecord{}, false, err
	}
	if checkNew != nil {
		if err := checkNew(route.ResponderGrantID, route.RequesterGrantID); err != nil {
			return FriendResolutionRecord{}, false, err
		}
	}
	queue, err := friendRequestActiveQueueCTE(ctx, tx)
	if err != nil {
		return FriendResolutionRecord{}, false, err
	}
	result, err := tx.ExecContext(ctx, queue+`
		INSERT INTO main.relay_friend_resolutions
			(relay_id,generation_id,requester_id,request_id,ciphertext_bytes,ciphertext_digest,expires_at_ms)
		SELECT :relay,:generation,:requester,:request,:size,:digest,:expires
		WHERE (SELECT COUNT(*) FROM active) < :max_count
		  AND (SELECT COALESCE(SUM(ciphertext_bytes),0) FROM active) <= :available_bytes`,
		sql.Named("relay", scope.RelayID), sql.Named("generation", scope.GenerationID),
		sql.Named("requester", key.RequesterID), sql.Named("request", key.RequestID),
		sql.Named("size", size), sql.Named("digest", desired.Digest[:]), sql.Named("expires", expires),
		sql.Named("max_count", limits.MaxReservations), sql.Named("available_bytes", limits.MaxReservedBytes-size))
	if err != nil {
		return FriendResolutionRecord{}, false, err
	}
	if count, err := result.RowsAffected(); err != nil {
		return FriendResolutionRecord{}, false, err
	} else if count != 1 {
		return FriendResolutionRecord{}, false, ErrFriendRequestQueueFull
	}
	return desired, false, nil
}

func RecordFriendResolutionPublication(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	key FriendRequestInboxKey, expected FriendResolutionRecord, sequence uint64) error {
	if sequence == 0 || sequence > math.MaxInt64 || expected.Released || (expected.Sequence != 0 && expected.Sequence != sequence) {
		return ErrFriendRequestBrokerConflict
	}
	next := expected
	next.Sequence = sequence
	return updateFriendResolutionRecord(ctx, tx, scope, key, expected, next)
}

func AcknowledgeFriendResolution(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	key FriendRequestInboxKey, digest [sha256.Size]byte) (time.Time, error) {
	route, err := ReadFriendResolutionRoute(ctx, tx, scope, now, key)
	if err != nil {
		return time.Time{}, err
	}
	current, err := ReadFriendResolutionRecord(ctx, tx, scope, key)
	if err != nil {
		return time.Time{}, err
	}
	if current.Sequence == 0 || current.Digest != digest || !current.ExpiresAt.After(now) || current.ExpiresAt.After(route.ExpiresAt) ||
		(current.Released && !current.Acknowledged) {
		return time.Time{}, ErrFriendResolutionUnavailable
	}
	if !current.Acknowledged {
		next := current
		next.Acknowledged = true
		if err := updateFriendResolutionRecord(ctx, tx, scope, key, current, next); err != nil {
			return time.Time{}, err
		}
	}
	return current.ExpiresAt, nil
}

// ReleaseFriendResolution retains the immutable response as a tombstone. The
// host caller must check ACK or expiry and confirm definitive broker absence
// under the same authority fence used by publication.
func ReleaseFriendResolution(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	key FriendRequestInboxKey, expected FriendResolutionRecord) error {
	next := expected
	next.Released = true
	return updateFriendResolutionRecord(ctx, tx, scope, key, expected, next)
}

func updateFriendResolutionRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, key FriendRequestInboxKey,
	expected, next FriendResolutionRecord) error {
	if !validFriendResolutionKey(tx, scope, key) || expected.Sequence > math.MaxInt64 || next.Sequence > math.MaxInt64 {
		return ErrFriendResolutionUnavailable
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE main.relay_friend_resolutions SET broker_sequence=?,acknowledged=?,released=?
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		  AND broker_sequence=? AND ciphertext_bytes=? AND ciphertext_digest=? AND expires_at_ms=?
		  AND acknowledged=? AND released=?`, int64(next.Sequence), next.Acknowledged, next.Released,
		scope.RelayID, scope.GenerationID, key.RequesterID, key.RequestID,
		int64(expected.Sequence), expected.CiphertextBytes, expected.Digest[:], expected.ExpiresAt.UnixMilli(), expected.Acknowledged, expected.Released)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrFriendRequestJournal
	}
	return nil
}

// FriendResolutionCleanupSweep retains bounded progress for a room. A
// scheduler should keep one per room. Concurrent runs cannot mix cursors.
type FriendResolutionCleanupSweep struct {
	mu    sync.Mutex
	scope FriendCodeScope
	after FriendRequestInboxKey
	end   FriendRequestInboxKey
}

// Reconcile selects a bounded batch in a verified authority snapshot. The
// caller holds the host room fence for the entire operation.
func (sweep *FriendResolutionCleanupSweep) Reconcile(ctx context.Context, db *sql.DB, broker DeviceMailboxCleanupBroker,
	scope FriendCodeScope, clock func() time.Time, limit int, verifySnapshot func(context.Context, *sql.Tx) error,
	beforeEffect func() error) (int, error) {
	if db == nil || broker == nil || clock == nil || verifySnapshot == nil || beforeEffect == nil {
		return 0, ErrFriendResolutionUnavailable
	}
	sweep.mu.Lock()
	defer sweep.mu.Unlock()
	keys, err := func() ([]FriendRequestInboxKey, error) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		if err := verifySnapshot(ctx, tx); err != nil {
			return nil, err
		}
		keys, err := sweep.candidates(ctx, tx, scope, clock(), limit)
		if err != nil {
			return nil, err
		}
		return keys, tx.Commit()
	}()
	if err != nil {
		return 0, err
	}
	var count int
	var sweepErr error
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return count, errors.Join(sweepErr, err)
		}
		if err := beforeEffect(); err != nil {
			return count, errors.Join(sweepErr, err)
		}
		changed, err := ReconcileFriendResolution(ctx, db, broker, scope, clock(), key)
		// A broker conflict stays charged and is retried on the next pass.
		sweep.after = key
		if err != nil {
			sweepErr = errors.Join(sweepErr, err)
		}
		if changed {
			count++
		}
	}
	return count, sweepErr
}

func (sweep *FriendResolutionCleanupSweep) candidates(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, limit int) ([]FriendRequestInboxKey, error) {
	if tx == nil || !scope.valid() || now.UnixMilli() <= 0 || limit < 1 || limit > maxFriendRequestCleanupBatch {
		return nil, ErrFriendResolutionUnavailable
	}
	present, err := friendRequestTrackingTablePresent(ctx, tx, FriendResolutionTable)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, ErrFriendRequestJournal
	}
	if scope != sweep.scope {
		sweep.scope = scope
		sweep.after, sweep.end = FriendRequestInboxKey{}, FriendRequestInboxKey{}
	}
	if sweep.end == (FriendRequestInboxKey{}) {
		// Snapshot the upper key so newly appended rows cannot keep one pass
		// open indefinitely. The next pass includes them.
		err := tx.QueryRowContext(ctx, `SELECT requester_id,request_id FROM main.relay_friend_resolutions
			WHERE relay_id=? AND generation_id=?
			ORDER BY requester_id DESC,request_id DESC LIMIT 1`, scope.RelayID, scope.GenerationID).
			Scan(&sweep.end.RequesterID, &sweep.end.RequestID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT requester_id,request_id FROM main.relay_friend_resolutions
		WHERE relay_id=? AND generation_id=? AND released=0 AND (acknowledged=1 OR expires_at_ms<=?)
		  AND (requester_id,request_id)>(?,?) AND (requester_id,request_id)<=(?,?)
		ORDER BY requester_id,request_id LIMIT ?`, scope.RelayID, scope.GenerationID, now.UnixMilli(),
		sweep.after.RequesterID, sweep.after.RequestID, sweep.end.RequesterID, sweep.end.RequestID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]FriendRequestInboxKey, 0, limit)
	for rows.Next() {
		var key FriendRequestInboxKey
		if err := rows.Scan(&key.RequesterID, &key.RequestID); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		sweep.after, sweep.end = FriendRequestInboxKey{}, FriendRequestInboxKey{}
	}
	return keys, nil
}
