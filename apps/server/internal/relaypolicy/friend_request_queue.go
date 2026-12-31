package relaypolicy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrFriendRequestQueueFull = errors.New("friend request queue reservation limit reached")
	ErrFriendRequestJournal   = errors.New("friend request reservation journal is inconsistent")
)

type FriendRequestQueueLimits struct {
	// DeviceBrokerBudget applies only to the device mailbox.
	DeviceBrokerBudget *DeviceMailboxBrokerBudget
	// DeviceBrokerV2Budget is set only after an exact Host-qualified split.
	DeviceBrokerV2Budget *DeviceMailboxBrokerBudget
	// DeviceBrokerV2DecisionDigest must match the pinned Host transition.
	DeviceBrokerV2DecisionDigest string
	// MaxRetainedReservations caps durable metadata, including released receipts. Zero uses MaxReservations.
	MaxRetainedReservations int64
	MaxEnvelopeBytes        int64
	MaxReservedBytes        int64
	MaxReservations         int64
}

type FriendRequestEnvelope struct {
	RequesterID              string // authenticated by the isolated request endpoint
	RequesterDeviceID        string
	RequesterGrantID         string
	RequirePreKeyClaim       bool
	RecipientRosterHead      string
	RecipientID              string
	RecipientDeviceID        string
	RequestID                string
	SenderSignalProof        string
	SenderRoster             string
	SenderRosterVerifiedAtMS int64
	QueueExpiresAt           time.Time // trusted deadline capped by verified signed validity
	Ciphertext               []byte
}

// ReserveFriendRequest records only metadata. The caller must run this in an
// immediate writer transaction, roll back on any error, and commit before
// handing bytes to the broker. The resulting reservation is neither broker
// acceptance nor delivery. A duplicate returns the existing reservation,
// leaving the broker adapter to reconcile the original ID before any publish.
func ReserveFriendRequest(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time, bearer string, limits FriendRequestQueueLimits, envelope FriendRequestEnvelope) (FriendRequestAdmission, error) {
	return ReserveFriendRequestChecked(ctx, tx, scope, now, bearer, limits, envelope, nil)
}

func ReserveFriendRequestChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time, bearer string,
	limits FriendRequestQueueLimits, envelope FriendRequestEnvelope, checkNew CheckNewGrantWork) (FriendRequestAdmission, error) {
	size := int64(len(envelope.Ciphertext))
	if tx == nil || !scope.valid() || !validGrantID(envelope.RequesterID) || !validGrantID(envelope.RecipientID) ||
		!validGrantID(envelope.RequestID) || envelope.RequesterID == envelope.RecipientID ||
		size <= 0 || limits.MaxEnvelopeBytes <= 0 || limits.MaxReservedBytes <= 0 || limits.MaxReservations <= 0 {
		return FriendRequestAdmission{}, ErrFriendCodeUnavailable
	}

	// Cap hashing before checking the bearer. Shrinking limits intentionally
	// stops accepting larger bodies, including retries, without removing rows.
	if size > limits.MaxEnvelopeBytes {
		return FriendRequestAdmission{}, ErrFriendRequestQueueFull
	}
	address := envelope.address()
	addressed := address != (FriendRequestAddress{})
	if addressed {
		if !address.valid() || (address.SenderRoster != "" && address.SenderRosterVerifiedAtMS > now.UnixMilli()) {
			return FriendRequestAdmission{}, ErrFriendCodeUnavailable
		}
		if _, err := ActiveGrantExpiry(ctx, tx, now.UnixMilli(), envelope.RequesterID, address.RequesterGrantID); err != nil {
			return FriendRequestAdmission{}, err
		}
		present, err := friendRequestAddressTablePresent(ctx, tx)
		if err != nil {
			return FriendRequestAdmission{}, err
		}
		if !present {
			return FriendRequestAdmission{}, ErrFriendRequestJournal
		}
	}

	admission, err := admitFriendRequestChecked(ctx, tx, scope, now, bearer, FriendCodeUse{
		RequesterID: envelope.RequesterID, RecipientID: envelope.RecipientID,
		RequesterDeviceID: envelope.RequesterDeviceID, RequesterGrantID: envelope.RequesterGrantID,
		RequirePreKeyClaim: envelope.RequirePreKeyClaim || addressed, RecipientRosterHead: envelope.RecipientRosterHead,
		RecipientDeviceID: address.RecipientDeviceID,
		RequestID:         envelope.RequestID, CiphertextDigest: sha256.Sum256(envelope.Ciphertext),
		QueueExpiresAt: envelope.QueueExpiresAt,
	}, checkNew)
	if err != nil {
		return FriendRequestAdmission{}, err
	}
	if admission.Duplicate {
		var reservedSize int64
		var reservedRecipient string
		err = tx.QueryRowContext(ctx, `
			SELECT recipient_id, ciphertext_bytes FROM relay_friend_request_reservations
			WHERE relay_id = ? AND generation_id = ? AND requester_id = ? AND request_id = ?`,
			scope.RelayID, scope.GenerationID, envelope.RequesterID, envelope.RequestID).Scan(&reservedRecipient, &reservedSize)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (reservedRecipient != envelope.RecipientID || reservedSize != size)) {
			return FriendRequestAdmission{}, ErrFriendRequestJournal
		}
		if err != nil {
			return FriendRequestAdmission{}, err
		}
		storedAddress, err := readFriendRequestAddress(ctx, tx, scope, envelope.RequesterID, envelope.RequestID, reservedRecipient)
		if err != nil {
			return FriendRequestAdmission{}, err
		}
		if !storedAddress.matchesRetry(address) {
			return FriendRequestAdmission{}, ErrFriendRequestConflict
		}
		return admission, nil
	}
	// Keep expired and ambiguous reservations charged until a reconciler
	// proves that no broker bytes can be delivered or remain in flight.
	retainedLimit := limits.MaxReservations
	if addressed && limits.MaxRetainedReservations != 0 {
		retainedLimit = limits.MaxRetainedReservations
	}
	if retainedLimit <= 0 {
		return FriendRequestAdmission{}, ErrFriendCodeUnavailable
	}
	queue, err := friendRequestActiveQueueCTE(ctx, tx)
	if err != nil {
		return FriendRequestAdmission{}, err
	}
	result, err := tx.ExecContext(ctx, queue+`
		INSERT INTO main.relay_friend_request_reservations
			(relay_id, generation_id, requester_id, request_id, recipient_id, ciphertext_bytes)
		SELECT :relay, :generation, :requester, :request, :recipient, :size
		WHERE (SELECT COUNT(*) FROM retained) < :retained_limit
		  AND (SELECT COUNT(*) FROM active) < :active_limit
		  AND (SELECT COALESCE(SUM(ciphertext_bytes), 0) FROM active) <= :available_bytes`,
		sql.Named("relay", scope.RelayID), sql.Named("generation", scope.GenerationID),
		sql.Named("requester", envelope.RequesterID), sql.Named("request", envelope.RequestID),
		sql.Named("recipient", envelope.RecipientID), sql.Named("size", size),
		sql.Named("retained_limit", retainedLimit), sql.Named("active_limit", limits.MaxReservations),
		sql.Named("available_bytes", limits.MaxReservedBytes-size))
	if err != nil {
		return FriendRequestAdmission{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return FriendRequestAdmission{}, err
	}
	if count != 1 {
		return FriendRequestAdmission{}, ErrFriendRequestQueueFull
	}
	if addressed {
		if err := insertFriendRequestAddress(ctx, tx, scope, envelope, address); err != nil {
			return FriendRequestAdmission{}, err
		}
	}
	return admission, nil
}

func friendRequestActiveQueueCTE(ctx context.Context, tx *sql.Tx) (string, error) {
	hasSettlements, err := friendRequestTrackingTablePresent(ctx, tx, FriendRequestSettlementTable)
	if err != nil {
		return "", err
	}
	var releaseFilter string
	if hasSettlements {
		releaseFilter = ` AND NOT EXISTS (
			SELECT 1 FROM main.relay_friend_request_settlements AS s
			WHERE s.relay_id=r.relay_id AND s.generation_id=r.generation_id
			  AND s.requester_id=r.requester_id AND s.request_id=r.request_id AND s.released=1
		)`
	}
	hasResolutions, err := friendRequestTrackingTablePresent(ctx, tx, FriendResolutionTable)
	if err != nil {
		return "", err
	}
	var resolutions string
	if hasResolutions {
		resolutions = ` UNION ALL SELECT ciphertext_bytes FROM main.relay_friend_resolutions
			WHERE relay_id=:relay AND generation_id=:generation AND released=0`
	}
	return `
		WITH retained AS (
			SELECT * FROM main.relay_friend_request_reservations
			WHERE relay_id=:relay AND generation_id=:generation
		), active AS (
			SELECT r.ciphertext_bytes FROM retained AS r WHERE 1=1` + releaseFilter + resolutions + `
		)`, nil
}
