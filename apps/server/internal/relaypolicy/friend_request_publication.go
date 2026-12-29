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

var (
	ErrFriendRequestBrokerConflict = errors.New("friend request broker record does not match reservation")
	ErrFriendRequestBrokerMissing  = errors.New("stored friend request is missing from broker")
	ErrFriendRequestBrokerPending  = errors.New("friend request broker acceptance unconfirmed")
)

// A broker lookup must report the actual stored digest, size and expiry, or an error if
// their status is unknown. Nil with no error means definitively absent.
// PutIfAbsent must atomically refuse an existing key without overwriting it.
// A PutIfAbsent error can mean the broker stored the ciphertext before failing.
type FriendRequestBroker interface {
	Lookup(context.Context, string) (*BrokerFriendRequest, error)
	PutIfAbsent(ctx context.Context, key string, ciphertext []byte, expiresAt time.Time) error
}

type BrokerFriendRequest struct {
	Sequence         uint64
	CiphertextBytes  int64
	CiphertextDigest [32]byte
	ExpiresAt        time.Time
}

type friendRequestPublication struct {
	recipient  string
	grantID    string
	address    FriendRequestAddress
	size       int64
	digest     [sha256.Size]byte
	expiresMS  int64
	sequence   int64
	settlement friendRequestSettlement
}

// OpaqueFriendIssueBasis is server-only authority for a narrow event capability.
// It is derived from one already published addressed request, never from a
// caller-supplied recipient grant or an unspent friend code. It does not
// authorize an ordinary DM route.
type OpaqueFriendIssueBasis struct {
	RequesterID, RequesterDeviceID, RequesterGrantID string
	RecipientID, RecipientDeviceID, RecipientGrantID string
	ExpiresAt                                        time.Time
}

func ReadOpaqueFriendIssueBasis(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	requesterID, requestID, recipientID string) (OpaqueFriendIssueBasis, error) {
	if tx == nil || !scope.valid() || !validGrantID(requesterID) || !validGrantID(requestID) ||
		!validGrantID(recipientID) || now.UnixMilli() <= 0 {
		return OpaqueFriendIssueBasis{}, ErrOpaqueFriendDenied
	}
	row, err := readFriendRequestPublication(ctx, tx, scope, now.UnixMilli(), requesterID, requestID, recipientID)
	if err != nil || row.sequence <= 0 || row.settlement.released || !row.address.valid() {
		return OpaqueFriendIssueBasis{}, ErrOpaqueFriendDenied
	}
	return OpaqueFriendIssueBasis{RequesterID: requesterID,
		RequesterDeviceID: row.address.RequesterDeviceID, RequesterGrantID: row.address.RequesterGrantID,
		RecipientID: row.recipient, RecipientDeviceID: row.address.RecipientDeviceID,
		RecipientGrantID: row.grantID, ExpiresAt: time.UnixMilli(row.expiresMS)}, nil
}

func readFriendRequestPublication(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, nowMS int64,
	requesterID, requestID, recipientID string) (friendRequestPublication, error) {
	row, err := readFriendRequestPublicationRecord(ctx, tx, scope, requesterID, requestID, recipientID)
	if err != nil {
		return friendRequestPublication{}, err
	}
	if nowMS <= 0 || nowMS >= row.expiresMS {
		return friendRequestPublication{}, ErrFriendCodeUnavailable
	}
	// Code expiry governs future admission. Publication of an already admitted
	// request still depends on the exact backing grant and request deadline.
	grantExpiry, err := friendCodeIssuerExpiry(ctx, tx, nowMS, row.recipient, row.grantID)
	if err != nil {
		return friendRequestPublication{}, err
	}
	if row.expiresMS > grantExpiry {
		return friendRequestPublication{}, ErrFriendRequestJournal
	}
	return row, nil
}

// Cleanup needs immutable metadata even after expiry or revocation. Do not
// use this snapshot to authorize handing data to a client.
func readFriendRequestPublicationRecord(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	requesterID, requestID, recipientID string) (friendRequestPublication, error) {
	var row friendRequestPublication
	var digest []byte
	err := tx.QueryRowContext(ctx, `
		SELECT r.recipient_id, c.issuer_grant_id, r.ciphertext_bytes, u.ciphertext_digest,
		       u.expires_at_ms, COALESCE(p.broker_sequence, 0)
		FROM relay_friend_request_reservations r
		JOIN relay_friend_code_uses u USING (relay_id, generation_id, requester_id, request_id)
		JOIN relay_friend_codes c ON c.relay_id = u.relay_id AND c.generation_id = u.generation_id
			AND c.code_id = u.code_id AND c.recipient_id = r.recipient_id
		LEFT JOIN relay_friend_request_publications p USING (relay_id, generation_id, requester_id, request_id)
		WHERE r.relay_id = ? AND r.generation_id = ? AND r.requester_id = ? AND r.request_id = ? AND (? = '' OR r.recipient_id = ?)`,
		scope.RelayID, scope.GenerationID, requesterID, requestID, recipientID, recipientID).
		Scan(&row.recipient, &row.grantID, &row.size, &digest, &row.expiresMS, &row.sequence)
	if errors.Is(err, sql.ErrNoRows) {
		return friendRequestPublication{}, ErrFriendRequestJournal
	}
	if err != nil {
		return friendRequestPublication{}, err
	}
	if row.size <= 0 || len(digest) != sha256.Size || row.sequence < 0 {
		return friendRequestPublication{}, ErrFriendRequestJournal
	}
	row.address, err = readFriendRequestAddress(ctx, tx, scope, requesterID, requestID, row.recipient)
	if err != nil {
		return friendRequestPublication{}, err
	}
	if row.address != (FriendRequestAddress{}) {
		row.settlement, err = readFriendRequestSettlement(ctx, tx, scope, FriendRequestInboxKey{RequesterID: requesterID, RequestID: requestID})
		if err != nil {
			return friendRequestPublication{}, err
		}
		if row.settlement.acknowledged && row.sequence <= 0 {
			return friendRequestPublication{}, ErrFriendRequestJournal
		}
	}
	row.digest = [sha256.Size]byte(digest)
	return row, nil
}

func friendRequestBrokerKey(scope FriendCodeScope, requesterID, requestID string) string {
	digest := sha256.Sum256([]byte("pawtalk-friend-request\x00" + scope.RelayID + "\x00" + scope.GenerationID +
		"\x00" + requesterID + "\x00" + requestID))
	return hex.EncodeToString(digest[:])
}

func loadFriendRequestPublication(ctx context.Context, db *sql.DB, scope FriendCodeScope, clock func() time.Time,
	requesterID, requestID, recipientID string) (friendRequestPublication, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return friendRequestPublication{}, err
	}
	defer tx.Rollback()
	row, err := readFriendRequestPublication(ctx, tx, scope, clock().UnixMilli(), requesterID, requestID, recipientID)
	if err != nil {
		return friendRequestPublication{}, err
	}
	return row, tx.Commit()
}

// PublishReservedFriendRequest publishes only after reading a committed
// reservation. Its caller must hold current generation/policy authority and
// serialize publication, deletion and reconciliation for this request. Broker
// records are staged and must remain unavailable to recipients until the
// publication commit and a fresh generation and grant check at delivery. No
// SQLite writer remains open across broker calls. A committed sequence proves
// broker storage only, and never recipient delivery.
func PublishReservedFriendRequest(ctx context.Context, db *sql.DB, broker FriendRequestBroker, scope FriendCodeScope,
	clock func() time.Time, envelope FriendRequestEnvelope) (uint64, error) {
	if !scope.valid() || db == nil || broker == nil || clock == nil || !validGrantID(envelope.RequesterID) ||
		!validGrantID(envelope.RecipientID) || !validGrantID(envelope.RequestID) {
		return 0, ErrFriendCodeUnavailable
	}
	row, err := loadFriendRequestPublication(ctx, db, scope, clock, envelope.RequesterID, envelope.RequestID, "")
	if err != nil {
		return 0, err
	}
	address := envelope.address()
	if row.recipient != envelope.RecipientID || row.size != int64(len(envelope.Ciphertext)) ||
		(address != (FriendRequestAddress{}) && !address.valid()) || !row.address.matchesRetry(address) {
		return 0, ErrFriendRequestConflict
	}
	ciphertext := bytes.Clone(envelope.Ciphertext)
	digest := sha256.Sum256(ciphertext)
	if row.digest != digest {
		return 0, ErrFriendRequestConflict
	}

	// Retain the original acceptance sequence after delivery. A sender
	// retry may have lost the original response and must not recreate bytes.
	if row.settlement.acknowledged {
		return uint64(row.sequence), nil
	}
	if row.settlement.released {
		return 0, ErrFriendCodeUnavailable
	}

	key := friendRequestBrokerKey(scope, envelope.RequesterID, envelope.RequestID)
	stored, err := broker.Lookup(ctx, key)
	if err != nil {
		return 0, err
	}
	if stored == nil {
		if row.sequence != 0 {
			return 0, ErrFriendRequestBrokerMissing
		}
		// Lookup may have blocked while a Community writer revoked the grant.
		// Recheck committed local authority immediately before staging bytes.
		current, err := loadFriendRequestPublication(ctx, db, scope, clock, envelope.RequesterID, envelope.RequestID, "")
		if err != nil {
			return 0, err
		}
		if current != row {
			return 0, ErrFriendRequestJournal
		}
		putErr := broker.PutIfAbsent(ctx, key, ciphertext, time.UnixMilli(row.expiresMS))
		stored, err = broker.Lookup(ctx, key)
		if err != nil || stored == nil {
			return 0, errors.Join(ErrFriendRequestBrokerPending, putErr, err)
		}
	}
	if stored.Sequence == 0 || stored.Sequence > math.MaxInt64 || stored.CiphertextBytes != row.size ||
		stored.CiphertextDigest != digest || stored.ExpiresAt.UnixMilli() != row.expiresMS {
		return 0, ErrFriendRequestBrokerConflict
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	current, err := readFriendRequestPublication(ctx, tx, scope, clock().UnixMilli(), envelope.RequesterID, envelope.RequestID, "")
	if err != nil {
		return 0, err
	}
	sequence := int64(stored.Sequence)
	existingSequence := current.sequence
	current.sequence = row.sequence
	if current != row || (row.sequence != 0 && existingSequence == 0) {
		return 0, ErrFriendRequestJournal
	}
	if (row.sequence != 0 && row.sequence != sequence) || (existingSequence != 0 && existingSequence != sequence) {
		return 0, ErrFriendRequestBrokerConflict
	}
	if existingSequence == 0 {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO relay_friend_request_publications
				(relay_id, generation_id, requester_id, request_id, broker_sequence)
			VALUES (?, ?, ?, ?, ?)`,
			scope.RelayID, scope.GenerationID, envelope.RequesterID, envelope.RequestID, sequence)
		if err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return stored.Sequence, nil
}
