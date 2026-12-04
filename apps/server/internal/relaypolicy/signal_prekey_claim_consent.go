package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	ConsentSignalPreKeyClaimTable   = "relay_consent_signal_prekey_claims"
	OwnDeviceSignalPreKeyClaimTable = "relay_own_device_signal_prekey_claims"
)

type ConsentSignalPreKeyClaim struct {
	ConsentDigest, AttemptID                         string
	RequesterID, RequesterDeviceID, RequesterGrantID string
	RequesterRosterHead                              string
	RecipientID, RecipientDeviceID, RecipientGrantID string
	RecipientRosterHead                              string
	ConsentExpiresAtMS                               int64
}

func (claim ConsentSignalPreKeyClaim) valid(ownDevice bool) bool {
	for _, id := range [...]string{claim.ConsentDigest, claim.AttemptID, claim.RequesterID, claim.RequesterDeviceID,
		claim.RequesterRosterHead, claim.RecipientID, claim.RecipientDeviceID, claim.RecipientRosterHead} {
		if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
			return false
		}
	}
	if ownDevice {
		return claim.RequesterID == claim.RecipientID && claim.RequesterDeviceID != claim.RecipientDeviceID &&
			claim.RequesterRosterHead == claim.RecipientRosterHead && claim.RequesterGrantID == claim.RecipientGrantID &&
			validGrantID(claim.RequesterGrantID)
	}
	return claim.RequesterID != claim.RecipientID && validGrantID(claim.RequesterGrantID) && validGrantID(claim.RecipientGrantID)
}

func signalPreKeyClaimTablePresent(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var kind string
	var strict bool
	err := tx.QueryRowContext(ctx, `SELECT type,strict FROM pragma_table_list WHERE schema='main' AND name=?`,
		table).Scan(&kind, &strict)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != "table" || !strict {
		return false, ErrSignalPreKeyDenied
	}
	return true, nil
}

// ClaimConsentSignalPreKey is called inside the gated immediate writer after
// verifying the exact active consent. Both claim lanes share unit allocation.
// An expired claim remains spent even if its proof can no longer be returned.
func ClaimConsentSignalPreKey(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim ConsentSignalPreKeyClaim,
) (ClaimedSignalPreKey, error) {
	return ClaimConsentSignalPreKeyChecked(ctx, tx, scope, now, claim, nil)
}

func ClaimConsentSignalPreKeyChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim ConsentSignalPreKeyClaim, checkNew CheckNewGrantWork) (ClaimedSignalPreKey, error) {
	return claimAuthorizedSignalPreKey(ctx, tx, scope, now, claim, false, checkNew)
}

// ClaimOwnDeviceSignalPreKey uses the same allocation pool as other ordinary
// prekey claims. The caller must first validate the live, exact operator-approved
// direction and supply a server-derived digest for that permission.
func ClaimOwnDeviceSignalPreKey(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim ConsentSignalPreKeyClaim,
) (ClaimedSignalPreKey, error) {
	return ClaimOwnDeviceSignalPreKeyChecked(ctx, tx, scope, now, claim, nil)
}

func ClaimOwnDeviceSignalPreKeyChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim ConsentSignalPreKeyClaim, checkNew CheckNewGrantWork) (ClaimedSignalPreKey, error) {
	return claimAuthorizedSignalPreKey(ctx, tx, scope, now, claim, true, checkNew)
}

func claimAuthorizedSignalPreKey(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim ConsentSignalPreKeyClaim, ownDevice bool, checkNew CheckNewGrantWork,
) (ClaimedSignalPreKey, error) {
	var result ClaimedSignalPreKey
	nowMS := now.UnixMilli()
	if tx == nil || !scope.valid() || nowMS <= 0 || claim.ConsentExpiresAtMS <= nowMS || !claim.valid(ownDevice) {
		return result, ErrSignalPreKeyDenied
	}
	table := ConsentSignalPreKeyClaimTable
	if ownDevice {
		table = OwnDeviceSignalPreKeyClaimTable
	}
	present, err := signalPreKeyClaimTablePresent(ctx, tx, table)
	if err != nil {
		return result, err
	}
	if !present {
		return result, ErrSignalPreKeyDenied
	}
	senderExpires, err := ActiveGrantExpiry(ctx, tx, nowMS, claim.RequesterID, claim.RequesterGrantID)
	if err != nil {
		return result, err
	}
	peerExpires, err := ActiveGrantExpiry(ctx, tx, nowMS, claim.RecipientID, claim.RecipientGrantID)
	if err != nil {
		return result, err
	}
	result.ExpiresAtMS = min(claim.ConsentExpiresAtMS, senderExpires, peerExpires)

	var stored ConsentSignalPreKeyClaim
	var publication SignalPreKeyPublication
	err = tx.QueryRowContext(ctx, `SELECT c.attempt_id,c.requester_id,c.requester_device_id,c.requester_grant_id,c.requester_roster_head,
		c.recipient_id,c.recipient_device_id,p.roster_head,p.grant_id,p.ec_prekey_id,p.pq_prekey_id,p.expires_at_ms,p.proof
		FROM main.`+table+` c JOIN main.relay_signal_prekey_publications p
		ON p.relay_id=c.relay_id AND p.generation_id=c.generation_id AND p.profile_id=c.recipient_id
			AND p.device_id=c.recipient_device_id AND p.ec_prekey_id=c.ec_prekey_id
		WHERE c.relay_id=? AND c.generation_id=? AND c.consent_digest=?`,
		scope.RelayID, scope.GenerationID, claim.ConsentDigest).Scan(&stored.AttemptID, &stored.RequesterID,
		&stored.RequesterDeviceID, &stored.RequesterGrantID, &stored.RequesterRosterHead, &stored.RecipientID,
		&stored.RecipientDeviceID, &stored.RecipientRosterHead, &stored.RecipientGrantID, &publication.ECPreKeyID,
		&publication.PQPreKeyID, &publication.ExpiresAtMS, &publication.Proof)
	switch {
	case err == nil:
		stored.ConsentDigest, stored.ConsentExpiresAtMS = claim.ConsentDigest, claim.ConsentExpiresAtMS
		if stored != claim {
			return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
		}
		if publication.ExpiresAtMS <= nowMS {
			result.AllocationExpired = !ownDevice
			return result, nil
		}
		publication.ProfileID, publication.DeviceID = stored.RecipientID, stored.RecipientDeviceID
		publication.RosterHead, publication.GrantID = stored.RecipientRosterHead, stored.RecipientGrantID
		if !publication.valid(nowMS) {
			return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
		}
		result.Publication = publication
		result.ExpiresAtMS = min(result.ExpiresAtMS, publication.ExpiresAtMS)
		return result, nil
	case !errors.Is(err, sql.ErrNoRows):
		return ClaimedSignalPreKey{}, err
	}

	// Reusing an operation under another consent is never an allocation retry.
	var competing bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.`+table+`
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND requester_device_id=? AND attempt_id=?)`,
		scope.RelayID, scope.GenerationID, claim.RequesterID, claim.RequesterDeviceID, claim.AttemptID).Scan(&competing)
	if err != nil {
		return ClaimedSignalPreKey{}, err
	}
	if competing {
		return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
	}
	if checkNew != nil {
		if err := checkNew(claim.RequesterGrantID, claim.RecipientGrantID); err != nil {
			return ClaimedSignalPreKey{}, err
		}
	}
	publication, err = selectUnclaimedSignalPreKey(ctx, tx, scope, nowMS, SignalPreKeyPublication{
		ProfileID: claim.RecipientID, DeviceID: claim.RecipientDeviceID, RosterHead: claim.RecipientRosterHead, GrantID: claim.RecipientGrantID,
	}, "")
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return ClaimedSignalPreKey{}, err
	}
	if !publication.valid(nowMS) {
		return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.`+table+`
		(relay_id,generation_id,consent_digest,attempt_id,requester_id,requester_device_id,requester_grant_id,
		 requester_roster_head,recipient_id,recipient_device_id,ec_prekey_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, claim.ConsentDigest, claim.AttemptID, claim.RequesterID, claim.RequesterDeviceID,
		claim.RequesterGrantID, claim.RequesterRosterHead, claim.RecipientID, claim.RecipientDeviceID, publication.ECPreKeyID); err != nil {
		return ClaimedSignalPreKey{}, err
	}
	return ClaimedSignalPreKey{Publication: publication, ExpiresAtMS: min(result.ExpiresAtMS, publication.ExpiresAtMS), Inserted: true}, nil
}
