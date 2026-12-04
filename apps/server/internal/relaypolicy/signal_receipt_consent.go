package relaypolicy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
)

const (
	ConsentSignalReceiptTable = "relay_consent_signal_receipts"
	ConsentSignalReceiptLimit = 1024
)

// A spent claim remains valid evidence of its original endpoints after the
// allocated prekey publication expires. It never proves device delivery.
func HasConsentSignalPreKeyAllocation(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, claim ConsentSignalPreKeyClaim) (bool, error) {
	return hasConsentSignalPreKeyAllocation(ctx, tx, scope, claim, 0)
}

// An expired allocation is evidence for issuing a new offer, independent of
// whether the prior consent or its first message ever reached a device.
func HasExpiredConsentSignalPreKeyAllocation(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, claim ConsentSignalPreKeyClaim,
	checkedAtMS int64,
) (bool, error) {
	if checkedAtMS <= 0 {
		return false, ErrSignalPreKeyDenied
	}
	return hasConsentSignalPreKeyAllocation(ctx, tx, scope, claim, checkedAtMS)
}

func hasConsentSignalPreKeyAllocation(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, claim ConsentSignalPreKeyClaim,
	expiredByMS int64,
) (bool, error) {
	if tx == nil || !scope.valid() || !claim.valid(false) {
		return false, ErrSignalPreKeyDenied
	}
	var found bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM main.relay_consent_signal_prekey_claims c
		JOIN main.relay_signal_prekey_publications p ON
			p.relay_id=c.relay_id AND p.generation_id=c.generation_id AND p.profile_id=c.recipient_id
			AND p.device_id=c.recipient_device_id AND p.ec_prekey_id=c.ec_prekey_id
		WHERE c.relay_id=? AND c.generation_id=? AND c.consent_digest=? AND c.attempt_id=?
			AND c.requester_id=? AND c.requester_device_id=? AND c.requester_grant_id=? AND c.requester_roster_head=?
			AND c.recipient_id=? AND c.recipient_device_id=? AND p.grant_id=? AND p.roster_head=?
			AND (?=0 OR p.expires_at_ms<=?))`,
		scope.RelayID, scope.GenerationID, claim.ConsentDigest, claim.AttemptID,
		claim.RequesterID, claim.RequesterDeviceID, claim.RequesterGrantID, claim.RequesterRosterHead,
		claim.RecipientID, claim.RecipientDeviceID, claim.RecipientGrantID, claim.RecipientRosterHead,
		expiredByMS, expiredByMS).Scan(&found)
	return found, err
}

func ReadConsentSignalReceipt(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, digest string) ([]byte, int64, error) {
	var ciphertext []byte
	var expiresAtMS int64
	err := tx.QueryRowContext(ctx, `SELECT ciphertext,expires_at_ms FROM main.relay_consent_signal_receipts
		WHERE relay_id=? AND generation_id=? AND consent_digest=?`, scope.RelayID, scope.GenerationID, digest).
		Scan(&ciphertext, &expiresAtMS)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if len(ciphertext) < 2 || len(ciphertext) > ConsentSignalReceiptLimit || expiresAtMS <= 0 {
		return nil, 0, ErrSignalPreKeyDenied
	}
	return ciphertext, expiresAtMS, nil
}

func StoreConsentSignalReceipt(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, digest string, ciphertext []byte, expiresAtMS int64) (bool, int64, error) {
	stored, storedExpiry, err := ReadConsentSignalReceipt(ctx, tx, scope, digest)
	if err != nil {
		return false, 0, err
	}
	if stored != nil {
		if !bytes.Equal(stored, ciphertext) {
			return false, 0, ErrSignalPreKeyDenied
		}
		return false, storedExpiry, nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_consent_signal_receipts
		(relay_id,generation_id,consent_digest,ciphertext,expires_at_ms) VALUES (?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, digest, ciphertext, expiresAtMS)
	return err == nil, expiresAtMS, err
}
