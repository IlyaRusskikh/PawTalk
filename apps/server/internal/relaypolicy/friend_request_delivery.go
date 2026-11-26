package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrFriendRequestNotPublished   = errors.New("friend request does not have committed broker acceptance")
	ErrFriendRequestDeliveryDenied = errors.New("friend request delivery denied")
)

const friendRequestHandoffLimit = 5 * time.Second

// The recipient identity comes from the authenticated device session. The
// requester and request IDs identify one queued envelope within the scope.
type FriendRequestDeliveryTarget struct {
	RequesterID       string
	RequestID         string
	RecipientID       string
	RecipientDeviceID string
	RequireAddress    bool
}

type FriendRequestRecipientAuthority struct {
	GrantID   string
	ExpiresAt time.Time
}

type FriendRequestDeliveryGate interface {
	// CheckRecipient verifies the current Relay generation, receive scope and
	// authorization of this device for the exact request in the writer snapshot.
	// Use local state and authenticate the recipient independently of input fields.
	CheckRecipient(context.Context, *sql.Tx, FriendCodeScope, FriendRequestDeliveryTarget) (FriendRequestRecipientAuthority, error)
	// HoldDelivery orders the final check and bounded handoff against local
	// grant revocations, device revocations and generation transitions. Release after
	// handoff, without holding the SQLite writer during the transport call.
	// Return a child of the caller context with a finite authorization deadline.
	HoldDelivery(context.Context, FriendCodeScope, FriendRequestDeliveryTarget) (held context.Context, release func(), err error)
}

type FriendRequestBrokerReader interface {
	// Get uses the exact sequence and key and bounds the returned ciphertext
	// to maxBytes and the configured envelope limit. Nil with no error means absent.
	Get(ctx context.Context, key string, sequence uint64, maxBytes int64) (*FriendRequestBrokerDelivery, error)
}

type FriendRequestBrokerDelivery struct {
	Sequence   uint64
	Ciphertext []byte
	ExpiresAt  time.Time
}

func loadFriendRequestDelivery(ctx context.Context, db *sql.DB, gate FriendRequestDeliveryGate, scope FriendCodeScope,
	clock func() time.Time, target FriendRequestDeliveryTarget) (friendRequestPublication, time.Time, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return friendRequestPublication{}, time.Time{}, err
	}
	defer tx.Rollback()
	authority, err := gate.CheckRecipient(ctx, tx, scope, target)
	if err != nil {
		return friendRequestPublication{}, time.Time{}, err
	}
	now := clock()
	if !validGrantID(authority.GrantID) || !authority.ExpiresAt.After(now) {
		return friendRequestPublication{}, time.Time{}, ErrFriendRequestDeliveryDenied
	}
	row, err := readFriendRequestPublication(ctx, tx, scope, now.UnixMilli(), target.RequesterID, target.RequestID, target.RecipientID)
	if errors.Is(err, ErrFriendRequestJournal) {
		return friendRequestPublication{}, time.Time{}, ErrFriendRequestDeliveryDenied
	}
	if err != nil {
		return friendRequestPublication{}, time.Time{}, err
	}
	if row.settlement.terminal() || authority.GrantID != row.grantID ||
		((target.RequireAddress || row.address.RecipientDeviceID != "") && row.address.RecipientDeviceID != target.RecipientDeviceID) {
		return friendRequestPublication{}, time.Time{}, ErrFriendRequestDeliveryDenied
	}
	if row.sequence == 0 {
		return friendRequestPublication{}, time.Time{}, ErrFriendRequestNotPublished
	}
	return row, authority.ExpiresAt, tx.Commit()
}

// DispatchPublishedFriendRequest reads staged broker bytes only for a
// committed publication and authorized recipient. The send callback must
// enforce the supplied absolute expiry throughout the bounded handoff. A
// successful handoff does not record recipient delivery or release the quota.
func DispatchPublishedFriendRequest(ctx context.Context, db *sql.DB, broker FriendRequestBrokerReader, gate FriendRequestDeliveryGate,
	scope FriendCodeScope, clock func() time.Time, target FriendRequestDeliveryTarget,
	send func(context.Context, []byte, time.Time) error) error {
	if !scope.valid() || db == nil || broker == nil || gate == nil || clock == nil || send == nil ||
		!validGrantID(target.RequesterID) || !validGrantID(target.RequestID) ||
		!validGrantID(target.RecipientID) || !validGrantID(target.RecipientDeviceID) {
		return ErrFriendRequestDeliveryDenied
	}
	row, _, err := loadFriendRequestDelivery(ctx, db, gate, scope, clock, target)
	if err != nil {
		return err
	}
	record, err := broker.Get(ctx, friendRequestBrokerKey(scope, target.RequesterID, target.RequestID),
		uint64(row.sequence), row.size)
	if err != nil {
		return err
	}
	if record == nil {
		return ErrFriendRequestBrokerMissing
	}
	if record.Sequence != uint64(row.sequence) || int64(len(record.Ciphertext)) != row.size ||
		record.ExpiresAt.UnixMilli() != row.expiresMS {
		return ErrFriendRequestBrokerConflict
	}
	ciphertext := bytes.Clone(record.Ciphertext)
	if sha256.Sum256(ciphertext) != row.digest {
		return ErrFriendRequestBrokerConflict
	}

	held, release, err := gate.HoldDelivery(ctx, scope, target)
	if err != nil {
		return err
	}
	if release == nil {
		return ErrFriendRequestDeliveryDenied
	}
	defer release()
	if held == nil {
		return ErrFriendRequestDeliveryDenied
	}
	if _, ok := held.Deadline(); !ok {
		return ErrFriendRequestDeliveryDenied
	}
	current, authorityExpiry, err := loadFriendRequestDelivery(held, db, gate, scope, clock, target)
	if err != nil {
		return err
	}
	if current != row {
		return ErrFriendRequestJournal
	}
	now := clock()
	if nowMS := now.UnixMilli(); nowMS <= 0 || nowMS >= row.expiresMS {
		return ErrFriendCodeUnavailable
	}
	if !authorityExpiry.After(now) {
		return ErrFriendRequestDeliveryDenied
	}
	expiresAt := time.UnixMilli(row.expiresMS)
	handoffCtx, cancel := context.WithTimeout(held, min(friendRequestHandoffLimit, expiresAt.Sub(now), authorityExpiry.Sub(now)))
	defer cancel()
	if err := handoffCtx.Err(); err != nil {
		return err
	}
	if err := send(handoffCtx, ciphertext, expiresAt); err != nil {
		return err
	}
	return handoffCtx.Err()
}
