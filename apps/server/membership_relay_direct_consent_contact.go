package main

import (
	"context"
	"database/sql"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

const relayDirectConsentContactTable = "relay_direct_consent_contacts"

const relayDirectConsentContactSchema = `CREATE TABLE IF NOT EXISTS main.relay_direct_consent_contacts (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
	requester_id TEXT NOT NULL, request_id TEXT NOT NULL,
	first_profile TEXT NOT NULL, first_device TEXT NOT NULL,
	second_profile TEXT NOT NULL, second_device TEXT NOT NULL,
	fence INTEGER NOT NULL CHECK (fence > 0),
	PRIMARY KEY (relay_id,generation_id,requester_id,request_id)
) STRICT, WITHOUT ROWID`

// Only the original addressed reservation can record the current fence. A
// duplicate request or later response must never rebase that evidence.
func recordRelayDirectConsentContact(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	envelope relaypolicy.FriendRequestEnvelope) error {
	first := relayDirectRoutePairDevice{envelope.RequesterID, envelope.RequesterDeviceID}
	second := relayDirectRoutePairDevice{envelope.RecipientID, envelope.RecipientDeviceID}
	if first.ProfileID > second.ProfileID {
		first, second = second, first
	}
	pair := relayDirectConsentPair{scope, first, second}
	if !pair.valid() || !validHexID(envelope.RequestID, 64) {
		return errRelayDirectRouteDenied
	}
	record, err := readOptionalRelayDirectConsent(ctx, tx, pair)
	if err != nil || record.fence == 0 {
		return err
	}
	if _, err := tx.ExecContext(ctx, relayDirectConsentContactSchema); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_direct_consent_contacts
		(relay_id,generation_id,requester_id,request_id,first_profile,first_device,second_profile,second_device,fence)
		VALUES (?,?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID, envelope.RequesterID, envelope.RequestID,
		first.ProfileID, first.DeviceID, second.ProfileID, second.DeviceID, record.fence)
	return err
}

func requireRelayDirectConsentContact(ctx context.Context, tx *sql.Tx, pair relayDirectConsentPair,
	key relaypolicy.FriendRequestInboxKey, fence int64) error {
	if fence == 0 {
		return nil
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentContactTable)
	if err != nil {
		return err
	}
	if !present {
		return errRelayDirectRouteDenied
	}
	var saved int64
	err = tx.QueryRowContext(ctx, `SELECT fence FROM main.relay_direct_consent_contacts
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		  AND first_profile=? AND first_device=? AND second_profile=? AND second_device=?`,
		pair.scope.RelayID, pair.scope.GenerationID, key.RequesterID, key.RequestID,
		pair.first.ProfileID, pair.first.DeviceID, pair.second.ProfileID, pair.second.DeviceID).Scan(&saved)
	if errors.Is(err, sql.ErrNoRows) || err == nil && saved != fence {
		return errRelayDirectRouteDenied
	}
	return err
}
