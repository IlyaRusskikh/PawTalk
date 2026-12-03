package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayStandbyCapabilityTable    = "relay_standby_capabilities"
	relayStandbyProposalCapability = "friends-standby-proposal-v1"
	relayStandbyTextCapability     = "friends-standby-text-v1"
)

func validRelayStandbyCapability(feature string) bool {
	return feature == relayStandbyProposalCapability || feature == relayStandbyTextCapability
}

func (mailbox relayDeviceMailbox) standbyCapabilityHTTPEnabled() bool {
	return mailbox.directConsentIssueHTTPEnabled() && mailbox.consentSignalIdentityHTTPEnabled() && mailbox.directConsent.standbyCapability
}

func requireRelayDeviceCapabilitySchema(ctx context.Context, tx *sql.Tx, feature string) error {
	if feature == relayFileGalleryCapabilityName {
		return requireRelayFileGalleryCapabilitySchema(ctx, tx)
	}
	if !validRelayStandbyCapability(feature) {
		return requireRelayReadReceiptCapabilitySchema(ctx, tx)
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayStandbyCapabilityTable)
	if err != nil {
		return err
	}
	if !present {
		return errRelayDirectRouteDenied
	}
	if err := verifyRelayWriteBoundary(ctx, tx, []string{relayStandbyCapabilityTable}, false); err != nil {
		return err
	}
	return verifyRelayWriteBoundary(ctx, tx, []string{relayStandbyCapabilityTable}, true)
}

func ensureRelayStandbyCapabilitySchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_standby_capabilities (
		relay_id TEXT NOT NULL,
		generation_id TEXT NOT NULL,
		profile_id TEXT NOT NULL CHECK (length(profile_id) = 64),
		device_id TEXT NOT NULL CHECK (length(device_id) = 64),
		feature TEXT NOT NULL CHECK (feature IN ('friends-standby-proposal-v1','friends-standby-text-v1')),
		roster_head TEXT NOT NULL CHECK (length(roster_head) = 64),
		issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms > 0),
		expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
		proof TEXT NOT NULL CHECK (length(CAST(proof AS BLOB)) BETWEEN 2 AND 1024 AND json_valid(proof)),
		PRIMARY KEY (relay_id, generation_id, profile_id, device_id, feature),
		FOREIGN KEY (relay_id, generation_id, profile_id)
			REFERENCES relay_session_rosters(relay_id, generation_id, profile_id)
	) STRICT`)
	if err != nil {
		return err
	}
	return requireRelayDeviceCapabilitySchema(ctx, tx, relayStandbyProposalCapability)
}

func storeRelayStandbyCapability(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	proof relayReadReceiptCapabilityProof, nowMS int64, maxRows int,
) error {
	encoded, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	// Retain the issue floor even after a shorter successor expires.
	if _, err := tx.ExecContext(ctx, `DELETE FROM main.relay_standby_capabilities
		WHERE relay_id=? AND generation_id=? AND (issued_at_ms<=? OR (profile_id=? AND roster_head<>?))`,
		scope.RelayID, scope.GenerationID, nowMS-relayReadReceiptLifetimeMS, proof.ProfileID, proof.RosterHead); err != nil {
		return err
	}
	var prior string
	err = tx.QueryRowContext(ctx, `SELECT proof FROM main.relay_standby_capabilities
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=? AND feature=?`,
		scope.RelayID, scope.GenerationID, proof.ProfileID, proof.DeviceID, proof.Feature).Scan(&prior)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_standby_capabilities WHERE relay_id=? AND generation_id=?`,
			scope.RelayID, scope.GenerationID).Scan(&count); err != nil {
			return err
		}
		if count >= maxRows {
			return errRelayDirectRouteDenied
		}
	case err != nil:
		return err
	case prior == string(encoded):
		return nil
	default:
		previous, err := parseRelayReadReceiptCapabilityProof(json.RawMessage(prior))
		if err != nil || previous.Feature != proof.Feature || previous.IssuedAtMS >= proof.IssuedAtMS {
			return errRelayDirectRouteDenied
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_standby_capabilities
		(relay_id,generation_id,profile_id,device_id,feature,roster_head,issued_at_ms,expires_at_ms,proof)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT (relay_id,generation_id,profile_id,device_id,feature) DO UPDATE SET
		roster_head=excluded.roster_head,issued_at_ms=excluded.issued_at_ms,expires_at_ms=excluded.expires_at_ms,proof=excluded.proof`,
		scope.RelayID, scope.GenerationID, proof.ProfileID, proof.DeviceID, proof.Feature, proof.RosterHead,
		proof.IssuedAtMS, proof.ExpiresAtMS, string(encoded))
	return err
}
