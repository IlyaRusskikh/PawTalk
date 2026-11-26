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

func friendResolutionBrokerKey(scope FriendCodeScope, key FriendRequestInboxKey) string {
	digest := sha256.Sum256([]byte("pawtalk-friend-resolution\x00" + scope.RelayID + "\x00" + scope.GenerationID +
		"\x00" + key.RequesterID + "\x00" + key.RequestID))
	return hex.EncodeToString(digest[:])
}

func validFriendResolutionBrokerScope(scope FriendCodeScope, key FriendRequestInboxKey) bool {
	return scope.valid() && validGrantID(key.RequesterID) && validGrantID(key.RequestID)
}

func readFriendResolutionForPublication(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, key FriendRequestInboxKey) (FriendResolutionRecord, error) {
	route, err := ReadFriendResolutionRoute(ctx, tx, scope, now, key)
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	row, err := ReadFriendResolutionRecord(ctx, tx, scope, key)
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	if !row.ExpiresAt.After(now) || row.ExpiresAt.After(route.ExpiresAt) || (row.Released && !row.Acknowledged) {
		return FriendResolutionRecord{}, ErrFriendRequestDeliveryDenied
	}
	return row, nil
}

func loadFriendResolutionForPublication(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	now time.Time, key FriendRequestInboxKey) (FriendResolutionRecord, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	defer tx.Rollback()
	row, err := readFriendResolutionForPublication(ctx, tx, scope, now, key)
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	return row, tx.Commit()
}

// PublishReservedFriendResolution stages the exact bytes of a committed
// reverse reservation. The caller serializes publication and cleanup under
// the current generation gate. The returned sequence proves broker storage.
func PublishReservedFriendResolution(ctx context.Context, db *sql.DB, broker FriendRequestBroker, scope FriendCodeScope,
	clock func() time.Time, key FriendRequestInboxKey, ciphertext []byte) (uint64, error) {
	if db == nil || broker == nil || clock == nil || !validFriendResolutionBrokerScope(scope, key) {
		return 0, ErrFriendRequestDeliveryDenied
	}
	row, err := loadFriendResolutionForPublication(ctx, db, scope, clock(), key)
	if err != nil {
		return 0, err
	}
	if row.CiphertextBytes != int64(len(ciphertext)) {
		return 0, ErrFriendRequestConflict
	}
	sealed := bytes.Clone(ciphertext)
	if sha256.Sum256(sealed) != row.Digest {
		return 0, ErrFriendRequestConflict
	}
	if row.Acknowledged {
		return row.Sequence, nil
	}

	brokerKey := friendResolutionBrokerKey(scope, key)
	stored, err := broker.Lookup(ctx, brokerKey)
	if err != nil {
		return 0, err
	}
	if stored == nil {
		if row.Sequence != 0 {
			return 0, ErrFriendRequestBrokerMissing
		}
		current, err := loadFriendResolutionForPublication(ctx, db, scope, clock(), key)
		if err != nil {
			return 0, err
		}
		if current != row {
			return 0, ErrFriendRequestJournal
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		putErr := broker.PutIfAbsent(ctx, brokerKey, sealed, row.ExpiresAt)
		stored, err = broker.Lookup(ctx, brokerKey)
		if err != nil || stored == nil {
			return 0, errors.Join(ErrFriendRequestBrokerPending, putErr, err)
		}
	}
	if stored.Sequence == 0 || stored.Sequence > math.MaxInt64 || stored.CiphertextBytes != row.CiphertextBytes ||
		stored.CiphertextDigest != row.Digest || !stored.ExpiresAt.Equal(row.ExpiresAt) ||
		(row.Sequence != 0 && row.Sequence != stored.Sequence) {
		return 0, ErrFriendRequestBrokerConflict
	}
	return commitFriendResolutionPublication(ctx, db, scope, clock(), key, row, stored.Sequence)
}

func commitFriendResolutionPublication(ctx context.Context, db *sql.DB, scope FriendCodeScope, now time.Time,
	key FriendRequestInboxKey, expected FriendResolutionRecord, sequence uint64) (uint64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	current, err := readFriendResolutionForPublication(ctx, tx, scope, now, key)
	if err != nil {
		return 0, err
	}
	if current != expected {
		return 0, ErrFriendRequestJournal
	}
	if current.Sequence == 0 {
		if err := RecordFriendResolutionPublication(ctx, tx, scope, key, current, sequence); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return sequence, nil
}

// ReadPublishedFriendResolution checks the retained publication against the
// exact broker record. The caller holds a live reverse handoff authorization.
func ReadPublishedFriendResolution(ctx context.Context, broker FriendRequestBrokerReader, scope FriendCodeScope,
	key FriendRequestInboxKey, row FriendResolutionRecord) ([]byte, error) {
	if broker == nil || !validFriendResolutionBrokerScope(scope, key) || row.Acknowledged || row.Released {
		return nil, ErrFriendRequestDeliveryDenied
	}
	if row.Sequence == 0 {
		return nil, ErrFriendRequestNotPublished
	}
	if row.Sequence > math.MaxInt64 || row.CiphertextBytes <= 0 || row.ExpiresAt.UnixMilli() <= 0 {
		return nil, ErrFriendRequestJournal
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stored, err := broker.Get(ctx, friendResolutionBrokerKey(scope, key), row.Sequence, row.CiphertextBytes)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if stored == nil {
		return nil, ErrFriendRequestBrokerMissing
	}
	if stored.Sequence != row.Sequence || int64(len(stored.Ciphertext)) != row.CiphertextBytes ||
		!stored.ExpiresAt.Equal(row.ExpiresAt) {
		return nil, ErrFriendRequestBrokerConflict
	}
	ciphertext := bytes.Clone(stored.Ciphertext)
	if sha256.Sum256(ciphertext) != row.Digest {
		return nil, ErrFriendRequestBrokerConflict
	}
	return ciphertext, nil
}

// ReconcileFriendResolution retires one acknowledged or expired reservation.
// Broker confirmation closes the publication key before SQLite frees quota.
// The caller serializes broker effects under current generation authority.
func ReconcileFriendResolution(ctx context.Context, db *sql.DB, broker DeviceMailboxCleanupBroker,
	scope FriendCodeScope, now time.Time, key FriendRequestInboxKey) (bool, error) {
	if db == nil || broker == nil || now.UnixMilli() <= 0 || !validFriendResolutionBrokerScope(scope, key) {
		return false, ErrFriendRequestDeliveryDenied
	}
	row, err := loadFriendResolutionForCleanup(ctx, db, scope, key)
	if err != nil {
		return false, err
	}
	if row.Released || (!row.Acknowledged && row.ExpiresAt.After(now)) {
		return false, nil
	}
	expected := BrokerFriendRequest{
		Sequence: row.Sequence, CiphertextBytes: row.CiphertextBytes, CiphertextDigest: row.Digest, ExpiresAt: row.ExpiresAt,
	}
	if err := ensureRelayBrokerAbsence(ctx, broker, friendResolutionBrokerKey(scope, key), expected,
		ErrFriendRequestBrokerConflict, ErrFriendRequestBrokerPending); err != nil {
		return false, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := ReleaseFriendResolution(ctx, tx, scope, key, row); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func loadFriendResolutionForCleanup(ctx context.Context, db *sql.DB, scope FriendCodeScope,
	key FriendRequestInboxKey) (FriendResolutionRecord, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	defer tx.Rollback()
	row, err := ReadFriendResolutionRecord(ctx, tx, scope, key)
	if err != nil {
		return FriendResolutionRecord{}, err
	}
	return row, tx.Commit()
}
