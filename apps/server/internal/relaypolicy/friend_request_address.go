package relaypolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const FriendRequestAddressTable = "relay_friend_request_addresses"
const FriendRequestSenderRosterTable = "relay_friend_request_sender_rosters"

const maxFriendRequestSenderProofBytes = 1024
const maxFriendRequestSenderRosterBytes = 8192

// FriendRequestAddress is immutable after reservation. SenderSignalProof and
// SenderRoster are public evidence verified by the authenticated submit adapter.
// Addresses reserved before roster snapshots were supported have neither roster
// bytes nor a verification timestamp.
type FriendRequestAddress struct {
	RecipientDeviceID        string
	RequesterDeviceID        string
	RequesterGrantID         string
	SenderSignalProof        string
	SenderRoster             string
	SenderRosterVerifiedAtMS int64
}

func validFriendRequestDeviceID(id string) bool {
	return len(id) == 64 && strings.Trim(id, "0123456789abcdef") == ""
}

func (address FriendRequestAddress) valid() bool {
	return validFriendRequestDeviceID(address.RecipientDeviceID) &&
		validFriendRequestDeviceID(address.RequesterDeviceID) &&
		validGrantID(address.RequesterGrantID) &&
		validFriendRequestJSONObject(address.SenderSignalProof, maxFriendRequestSenderProofBytes) &&
		((address.SenderRoster == "" && address.SenderRosterVerifiedAtMS == 0) ||
			(address.SenderRosterVerifiedAtMS > 0 && validFriendRequestJSONObject(address.SenderRoster, maxFriendRequestSenderRosterBytes)))
}

func validFriendRequestJSONObject(value string, limit int) bool {
	return len(value) >= 2 && len(value) <= limit && value[0] == '{' &&
		value[len(value)-1] == '}' && json.Valid([]byte(value))
}

func (address FriendRequestAddress) matchesRetry(retry FriendRequestAddress) bool {
	// An older address can be retried after upgrade, but a retry must never
	// add a historical verification record to an existing address.
	if address.SenderRoster == "" {
		retry.SenderRoster = ""
	}
	retry.SenderRosterVerifiedAtMS = address.SenderRosterVerifiedAtMS
	return address == retry
}

func (envelope FriendRequestEnvelope) address() FriendRequestAddress {
	if envelope.RecipientDeviceID == "" && envelope.SenderSignalProof == "" &&
		envelope.SenderRoster == "" && envelope.SenderRosterVerifiedAtMS == 0 {
		return FriendRequestAddress{}
	}
	return FriendRequestAddress{
		RecipientDeviceID:        envelope.RecipientDeviceID,
		RequesterDeviceID:        envelope.RequesterDeviceID,
		RequesterGrantID:         envelope.RequesterGrantID,
		SenderSignalProof:        envelope.SenderSignalProof,
		SenderRoster:             envelope.SenderRoster,
		SenderRosterVerifiedAtMS: envelope.SenderRosterVerifiedAtMS,
	}
}

func friendRequestAddressTablePresent(ctx context.Context, tx *sql.Tx) (bool, error) {
	return friendRequestTrackingTablePresent(ctx, tx, FriendRequestAddressTable)
}

func friendRequestTrackingTablePresent(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var kind string
	var strict int
	err := tx.QueryRowContext(ctx, `
		SELECT type, strict FROM pragma_table_list WHERE schema='main' AND name=? COLLATE NOCASE`,
		table).Scan(&kind, &strict)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != "table" || strict != 1 {
		return false, ErrFriendRequestJournal
	}
	return true, nil
}

func readFriendRequestAddress(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	requesterID, requestID, recipientID string) (FriendRequestAddress, error) {
	present, err := friendRequestAddressTablePresent(ctx, tx)
	if err != nil || !present {
		return FriendRequestAddress{}, err
	}
	var address FriendRequestAddress
	var storedRecipient string
	err = tx.QueryRowContext(ctx, `
		SELECT recipient_id, recipient_device_id, requester_device_id, requester_grant_id, sender_signal_proof
		FROM main.relay_friend_request_addresses
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?`,
		scope.RelayID, scope.GenerationID, requesterID, requestID).
		Scan(&storedRecipient, &address.RecipientDeviceID, &address.RequesterDeviceID, &address.RequesterGrantID, &address.SenderSignalProof)
	if errors.Is(err, sql.ErrNoRows) {
		return FriendRequestAddress{}, nil
	}
	if err != nil {
		return FriendRequestAddress{}, err
	}
	present, err = friendRequestTrackingTablePresent(ctx, tx, FriendRequestSenderRosterTable)
	if err != nil {
		return FriendRequestAddress{}, err
	}
	if present {
		err = tx.QueryRowContext(ctx, `
			SELECT sender_roster, verified_at_ms FROM main.relay_friend_request_sender_rosters
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?`,
			scope.RelayID, scope.GenerationID, requesterID, requestID).
			Scan(&address.SenderRoster, &address.SenderRosterVerifiedAtMS)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return FriendRequestAddress{}, err
		}
	}
	if storedRecipient != recipientID || !address.valid() {
		return FriendRequestAddress{}, ErrFriendRequestJournal
	}
	return address, nil
}

// ReadFriendDecisionRequesterBasis pins the original exact author and grant of an
// addressed request. A later sibling with the same profile/root cannot take
// over a pending decision ACK merely by presenting a current session.
func ReadFriendDecisionRequesterBasis(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	requesterID, requestID, recipientID string) (string, string, error) {
	if tx == nil || !scope.valid() || !validFriendRequestDeviceID(requesterID) ||
		!validFriendRequestDeviceID(requestID) || !validFriendRequestDeviceID(recipientID) {
		return "", "", ErrFriendRequestDeliveryDenied
	}
	address, err := readFriendRequestAddress(ctx, tx, scope, requesterID, requestID, recipientID)
	if err != nil || !address.valid() {
		return "", "", ErrFriendRequestDeliveryDenied
	}
	return address.RequesterDeviceID, address.RequesterGrantID, nil
}

func insertFriendRequestAddress(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	envelope FriendRequestEnvelope, address FriendRequestAddress) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO main.relay_friend_request_addresses
		(relay_id,generation_id,requester_id,request_id,recipient_id,recipient_device_id,
		 requester_device_id,requester_grant_id,sender_signal_proof) VALUES (?,?,?,?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, envelope.RequesterID, envelope.RequestID,
		envelope.RecipientID, address.RecipientDeviceID, address.RequesterDeviceID,
		address.RequesterGrantID, address.SenderSignalProof)
	if err != nil || address.SenderRoster == "" {
		return err
	}
	present, err := friendRequestTrackingTablePresent(ctx, tx, FriendRequestSenderRosterTable)
	if err != nil {
		return err
	}
	if !present {
		return ErrFriendRequestJournal
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_friend_request_sender_rosters
		(relay_id,generation_id,requester_id,request_id,sender_roster,verified_at_ms) VALUES (?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, envelope.RequesterID, envelope.RequestID,
		address.SenderRoster, address.SenderRosterVerifiedAtMS)
	return err
}

// ReadPublishedFriendRequestAddress authorizes an addressed metadata read
// without contacting the broker. The caller supplies the session's device
// and grant, and holds its local handoff authority through the response.
func ReadPublishedFriendRequestAddress(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	target FriendRequestDeliveryTarget, grantID string) (FriendRequestAddress, time.Time, error) {
	row, err := readPublishedAddressedFriendRequest(ctx, tx, scope, now, target, grantID)
	if err != nil {
		return FriendRequestAddress{}, time.Time{}, err
	}
	if row.settlement.terminal() {
		return FriendRequestAddress{}, time.Time{}, ErrFriendRequestDeliveryDenied
	}
	return row.address, time.UnixMilli(row.expiresMS), nil
}

func readPublishedAddressedFriendRequest(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	target FriendRequestDeliveryTarget, grantID string) (friendRequestPublication, error) {
	if tx == nil || !scope.valid() || !validGrantID(target.RequesterID) || !validGrantID(target.RequestID) ||
		!validGrantID(target.RecipientID) || !validFriendRequestDeviceID(target.RecipientDeviceID) || !validGrantID(grantID) {
		return friendRequestPublication{}, ErrFriendRequestDeliveryDenied
	}
	row, err := readFriendRequestPublication(ctx, tx, scope, now.UnixMilli(), target.RequesterID, target.RequestID, target.RecipientID)
	if errors.Is(err, ErrFriendRequestJournal) {
		return friendRequestPublication{}, ErrFriendRequestDeliveryDenied
	}
	if err != nil {
		return friendRequestPublication{}, err
	}
	if row.grantID != grantID || row.address.RecipientDeviceID != target.RecipientDeviceID {
		return friendRequestPublication{}, ErrFriendRequestDeliveryDenied
	}
	if row.sequence == 0 {
		return friendRequestPublication{}, ErrFriendRequestNotPublished
	}
	return row, nil
}
