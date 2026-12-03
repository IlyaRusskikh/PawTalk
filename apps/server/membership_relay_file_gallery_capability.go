package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayFileGalleryCapabilityName   = "friends-file-gallery-v4"
	relayFileGalleryCapabilityTable  = "relay_file_gallery_capabilities"
	relayFileGalleryClockTable       = "relay_file_gallery_clock"
	relayFileGalleryCapabilityHeader = "PawTalk-File-Gallery-Capability"
)

func (mailbox relayDeviceMailbox) fileGalleryCapabilityHTTPEnabled() bool {
	if !mailbox.directConsentIssueHTTPEnabled() || !mailbox.consentSignalIdentityHTTPEnabled() ||
		!mailbox.directConsent.fileGalleryCapability || !mailbox.attachmentStorageReady() {
		return false
	}
	_, resumable := mailbox.attachments.files.(relayAttachmentResumableStore)
	return resumable
}

func requireRelayFileGalleryCapabilitySchema(ctx context.Context, tx *sql.Tx) error {
	tables := []string{relayFileGalleryCapabilityTable, relayFileGalleryClockTable}
	for _, table := range tables {
		present, err := relayStrictRouteTablePresent(ctx, tx, table)
		if err != nil {
			return err
		}
		if !present {
			return errRelayDirectRouteDenied
		}
	}
	if err := verifyRelayWriteBoundary(ctx, tx, tables, false); err != nil {
		return err
	}
	return verifyRelayWriteBoundary(ctx, tx, tables, true)
}

func ensureRelayFileGalleryCapabilitySchema(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope) error {
	// This derived, generation-bound data has no foreign keys into the base
	// schema. A prior Server can still reset its roster while leaving these
	// optional tables inert. A qualified startup retires any detached scope.
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_file_gallery_capabilities (
		relay_id TEXT NOT NULL CHECK (length(relay_id) = 64),
		generation_id TEXT NOT NULL CHECK (length(generation_id) = 64),
		profile_id TEXT NOT NULL CHECK (length(profile_id) = 64),
		device_id TEXT NOT NULL CHECK (length(device_id) = 64),
		roster_head TEXT NOT NULL CHECK (length(roster_head) = 64),
		issued_at_ms INTEGER NOT NULL CHECK (issued_at_ms > 0),
		expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > issued_at_ms),
		proof TEXT NOT NULL CHECK (length(CAST(proof AS BLOB)) BETWEEN 2 AND 1024 AND json_valid(proof)),
		PRIMARY KEY (relay_id, generation_id, profile_id, device_id)
	) STRICT`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_file_gallery_clock (
		relay_id TEXT NOT NULL CHECK (length(relay_id) = 64),
		generation_id TEXT NOT NULL CHECK (length(generation_id) = 64),
		observed_at_ms INTEGER NOT NULL CHECK (observed_at_ms > 0),
		PRIMARY KEY (relay_id, generation_id)
	) STRICT`); err != nil {
		return err
	}
	if err := requireRelayFileGalleryCapabilitySchema(ctx, tx); err != nil {
		return err
	}
	for _, table := range []string{relayFileGalleryCapabilityTable, relayFileGalleryClockTable} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM main."+table+" WHERE relay_id<>? OR generation_id<>?", scope.RelayID, scope.GenerationID); err != nil {
			return err
		}
	}
	return nil
}

func observeRelayFileGalleryClock(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, nowMS int64) error {
	if nowMS <= 0 || nowMS > relayHostSafeInteger {
		return errRelayDirectRouteDenied
	}
	var prior int64
	err := tx.QueryRowContext(ctx, `SELECT observed_at_ms FROM main.relay_file_gallery_clock
		WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).Scan(&prior)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if prior > nowMS {
		return errRelayDirectRouteDenied
	}
	if prior == nowMS {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_file_gallery_clock (relay_id,generation_id,observed_at_ms) VALUES (?,?,?)
		ON CONFLICT (relay_id,generation_id) DO UPDATE SET observed_at_ms=excluded.observed_at_ms`, scope.RelayID, scope.GenerationID, nowMS)
	return err
}

func verifyRelayFileGallerySignalIdentity(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	proof relayReadReceiptCapabilityProof, roster storedRelayRoster, now time.Time,
) error {
	if err := requireRelaySignalIdentitySchema(ctx, tx); err != nil {
		return err
	}
	identity, err := readRelaySignalIdentity(ctx, tx, scope, proof.ProfileID, proof.DeviceID)
	if err != nil || identity.SignalPublicKey != proof.SignalPublicKey || verifyRelaySignalIdentity(identity, roster, now) != nil {
		return errRelayDirectRouteDenied
	}
	return nil
}
