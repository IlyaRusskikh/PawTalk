package relaypolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

var ErrFriendDecisionHeadDenied = errors.New("friend decision head transition denied")

type FriendDecisionHead struct {
	RequesterID, RequestID, RequestDigest string
	RecipientID, CurrentDeviceID          string
	Epoch                                 int
	HeadDigest                            string
	Phase                                 string
	PendingDigest, AckDigest              string
	ClosedAtMS                            int64
}

func validDecisionHex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			if value[i] < 'a' || value[i] > 'f' {
				return false
			}
		}
	}
	return true
}

func validDecisionScope(scope FriendCodeScope, head FriendDecisionHead) bool {
	return validDecisionHex(scope.RelayID) && validDecisionHex(scope.GenerationID) &&
		validDecisionHex(head.RequesterID) && validDecisionHex(head.RequestID) &&
		validDecisionHex(head.RequestDigest) && validDecisionHex(head.RecipientID) &&
		validDecisionHex(head.CurrentDeviceID) && validDecisionHex(head.HeadDigest) &&
		head.RequesterID != head.RecipientID && head.Epoch >= 0 && head.Epoch <= 17
}

func friendDecisionAffected(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrFriendDecisionHeadDenied
	}
	return nil
}

// The signed requester commitment is stored before delivery, but it does not
// authorize an accepting holder until the recipient verifies the E2EE request
// and installs a separately signed genesis under Host PREPARE.
func InsertFriendDecisionPending(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, head FriendDecisionHead, commitment string) error {
	if tx == nil || !validDecisionScope(scope, head) || head.Epoch != 0 ||
		head.Phase != "PENDING" || head.PendingDigest != "" || head.AckDigest != "" || head.ClosedAtMS != 0 ||
		len(commitment) < 2 || len(commitment) > 2048 || !json.Valid([]byte(commitment)) {
		return ErrFriendDecisionHeadDenied
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_heads
		(relay_id,generation_id,requester_id,request_id,request_digest,recipient_id,
		 current_device_id,epoch,head_digest,phase,commitment_json)
		VALUES (?,?,?,?,?,?,?,?,?,'PENDING',?)`, scope.RelayID, scope.GenerationID,
		head.RequesterID, head.RequestID, head.RequestDigest, head.RecipientID,
		head.CurrentDeviceID, head.Epoch, head.HeadDigest, commitment)
	return friendDecisionAffected(result, err)
}

// The signed public commitment is readable only through an authorized
// addressed-request path. The caller must reverify it against the Host-pinned
// head before exposing it to a recipient.
func ReadFriendDecisionCommitment(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	requesterID, requestID string) (FriendDecisionHead, string, error) {
	var head FriendDecisionHead
	var commitment string
	if tx == nil || !scope.valid() || !validDecisionHex(requesterID) || !validDecisionHex(requestID) {
		return head, "", ErrFriendDecisionHeadDenied
	}
	err := tx.QueryRowContext(ctx, `SELECT request_digest,recipient_id,current_device_id,epoch,
		head_digest,phase,pending_digest,ack_digest,closed_at_ms,commitment_json
		FROM main.relay_friend_decision_heads WHERE relay_id=? AND generation_id=?
		AND requester_id=? AND request_id=?`, scope.RelayID, scope.GenerationID,
		requesterID, requestID).Scan(&head.RequestDigest, &head.RecipientID,
		&head.CurrentDeviceID, &head.Epoch, &head.HeadDigest, &head.Phase,
		&head.PendingDigest, &head.AckDigest, &head.ClosedAtMS, &commitment)
	if err != nil {
		return FriendDecisionHead{}, "", ErrFriendDecisionHeadDenied
	}
	head.RequesterID, head.RequestID = requesterID, requestID
	if !validDecisionScope(scope, head) || len(commitment) < 2 || len(commitment) > 2048 ||
		!json.Valid([]byte(commitment)) {
		return FriendDecisionHead{}, "", ErrFriendDecisionHeadDenied
	}
	return head, commitment, nil
}

// Every caller must wrap the exact transition in authority.plan and
// authority.commitPrepared. A signed Client proof and current roster/grant
// must be verified before reaching this ledger; this package grants nothing.
func InsertFriendDecisionGenesis(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, head FriendDecisionHead) error {
	if tx == nil || !validDecisionScope(scope, head) || head.Epoch != 1 ||
		head.Phase != "ACTIVE" || head.PendingDigest != "" || head.AckDigest != "" || head.ClosedAtMS != 0 {
		return ErrFriendDecisionHeadDenied
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_heads
		(relay_id,generation_id,requester_id,request_id,request_digest,recipient_id,
		 current_device_id,epoch,head_digest,phase)
		VALUES (?,?,?,?,?,?,?,?,?,'ACTIVE')`, scope.RelayID, scope.GenerationID,
		head.RequesterID, head.RequestID, head.RequestDigest, head.RecipientID,
		head.CurrentDeviceID, head.Epoch, head.HeadDigest)
	return friendDecisionAffected(result, err)
}

// Activation never infers recipient consent from delivery or Relay ACK. Its
// caller must verify the exact recipient-signed genesis and Host PREPARE before
// replacing the pinned requester commitment with the epoch-one decision head.
func ConfirmFriendDecisionGenesis(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	pending FriendDecisionHead, genesisDigest string) error {
	if tx == nil || !validDecisionScope(scope, pending) || pending.Epoch != 0 ||
		pending.Phase != "PENDING" || pending.PendingDigest != "" || pending.AckDigest != "" ||
		pending.ClosedAtMS != 0 || !validDecisionHex(genesisDigest) || genesisDigest == pending.HeadDigest {
		return ErrFriendDecisionHeadDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_decision_heads
		SET epoch=1,head_digest=?,phase='ACTIVE'
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		AND request_digest=? AND recipient_id=? AND current_device_id=?
		AND epoch=0 AND head_digest=? AND phase='PENDING' AND pending_digest=''
		AND ack_digest='' AND closed_at_ms=0`, genesisDigest,
		scope.RelayID, scope.GenerationID, pending.RequesterID, pending.RequestID,
		pending.RequestDigest, pending.RecipientID, pending.CurrentDeviceID, pending.HeadDigest)
	return friendDecisionAffected(result, err)
}

func BeginFriendDecisionTransfer(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	current FriendDecisionHead, intentDigest string) error {
	if tx == nil || !validDecisionScope(scope, current) || current.Phase != "ACTIVE" ||
		current.PendingDigest != "" || current.AckDigest != "" || current.ClosedAtMS != 0 ||
		current.Epoch >= 17 || !validDecisionHex(intentDigest) {
		return ErrFriendDecisionHeadDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_decision_heads
		SET phase='TRANSFERRING',pending_digest=?
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		AND request_digest=? AND recipient_id=? AND current_device_id=? AND epoch=?
		AND head_digest=? AND phase='ACTIVE' AND pending_digest='' AND ack_digest='' AND closed_at_ms=0`,
		intentDigest, scope.RelayID, scope.GenerationID, current.RequesterID, current.RequestID,
		current.RequestDigest, current.RecipientID, current.CurrentDeviceID, current.Epoch, current.HeadDigest)
	return friendDecisionAffected(result, err)
}

func RecordFriendDecisionAck(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	current FriendDecisionHead, ackDigest string) error {
	if tx == nil || !validDecisionScope(scope, current) || current.Phase != "TRANSFERRING" ||
		!validDecisionHex(current.PendingDigest) || current.AckDigest != "" || current.ClosedAtMS != 0 ||
		!validDecisionHex(ackDigest) {
		return ErrFriendDecisionHeadDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_decision_heads SET ack_digest=?
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		AND request_digest=? AND recipient_id=? AND current_device_id=? AND epoch=?
		AND head_digest=? AND phase='TRANSFERRING' AND pending_digest=? AND ack_digest='' AND closed_at_ms=0`,
		ackDigest, scope.RelayID, scope.GenerationID, current.RequesterID, current.RequestID,
		current.RequestDigest, current.RecipientID, current.CurrentDeviceID, current.Epoch,
		current.HeadDigest, current.PendingDigest)
	return friendDecisionAffected(result, err)
}

func ConfirmFriendDecisionTransfer(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	current FriendDecisionHead, successorDeviceID, confirmationDigest string) error {
	if tx == nil || !validDecisionScope(scope, current) || current.Phase != "TRANSFERRING" ||
		!validDecisionHex(current.PendingDigest) || !validDecisionHex(current.AckDigest) ||
		current.ClosedAtMS != 0 || current.Epoch >= 17 ||
		!validDecisionHex(successorDeviceID) || successorDeviceID == current.CurrentDeviceID ||
		!validDecisionHex(confirmationDigest) {
		return ErrFriendDecisionHeadDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_decision_heads
		SET current_device_id=?,epoch=?,head_digest=?,phase='ACTIVE',pending_digest='',ack_digest=''
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		AND request_digest=? AND recipient_id=? AND current_device_id=? AND epoch=?
		AND head_digest=? AND phase='TRANSFERRING' AND pending_digest=? AND ack_digest=? AND closed_at_ms=0`,
		successorDeviceID, current.Epoch+1, confirmationDigest, scope.RelayID, scope.GenerationID,
		current.RequesterID, current.RequestID, current.RequestDigest, current.RecipientID,
		current.CurrentDeviceID, current.Epoch, current.HeadDigest, current.PendingDigest, current.AckDigest)
	return friendDecisionAffected(result, err)
}

func CloseFriendDecisionHead(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	current FriendDecisionHead, closureDigest string, closedAtMS int64) error {
	if tx == nil || !validDecisionScope(scope, current) || current.Phase != "ACTIVE" ||
		current.PendingDigest != "" || current.AckDigest != "" || current.ClosedAtMS != 0 ||
		!validDecisionHex(closureDigest) || closedAtMS <= 0 {
		return ErrFriendDecisionHeadDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_friend_decision_heads
		SET phase='CLOSED',head_digest=?,closed_at_ms=?
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		AND request_digest=? AND recipient_id=? AND current_device_id=? AND epoch=?
		AND head_digest=? AND phase='ACTIVE' AND pending_digest='' AND ack_digest='' AND closed_at_ms=0`,
		closureDigest, closedAtMS, scope.RelayID, scope.GenerationID, current.RequesterID,
		current.RequestID, current.RequestDigest, current.RecipientID, current.CurrentDeviceID,
		current.Epoch, current.HeadDigest)
	return friendDecisionAffected(result, err)
}
