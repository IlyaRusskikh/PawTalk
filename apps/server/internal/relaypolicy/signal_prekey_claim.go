package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const SignalPreKeyClaimTable = "relay_signal_prekey_claims"

const maxSignalPreKeyClaimsPerCode = 10 // Maximum devices in a Friends roster.

type SignalPreKeyClaim struct {
	RequesterID, RequesterDeviceID, RequesterGrantID    string
	RecipientID, RecipientDeviceID, RecipientRosterHead string
	RequestID, FriendCode                               string
}

type ClaimedSignalPreKey struct {
	Publication       SignalPreKeyPublication
	ExpiresAtMS       int64
	Inserted          bool
	AllocationExpired bool // An exact committed consent claim retains a spent publication.
}

func (claim SignalPreKeyClaim) valid() bool {
	return claim.validTarget(false)
}

func (claim SignalPreKeyClaim) validTarget(optionalRecipientDevice bool) bool {
	for _, id := range [...]string{claim.RequesterID, claim.RequesterDeviceID, claim.RecipientID,
		claim.RecipientRosterHead, claim.RequestID} {
		if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
			return false
		}
	}
	device := claim.RecipientDeviceID
	if !(optionalRecipientDevice && device == "") &&
		(len(device) != 64 || strings.Trim(device, "0123456789abcdef") != "") {
		return false
	}
	return claim.RequesterID != claim.RecipientID && validGrantID(claim.RequesterGrantID)
}

// ClaimSignalPreKey reserves only an ordinary pair. The caller supplies
// authenticated sender/device IDs and the verified recipient's current roster
// head and device. A live empty result permits waiting; an expired or obsolete
// claim remains allocated. The caller must commit before returning a new pair.
func ClaimSignalPreKey(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim SignalPreKeyClaim) (ClaimedSignalPreKey, error) {
	return ClaimSignalPreKeyChecked(ctx, tx, scope, now, claim, nil)
}

func ClaimSignalPreKeyChecked(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim SignalPreKeyClaim, checkNew CheckNewGrantWork) (ClaimedSignalPreKey, error) {
	nowMS := now.UnixMilli()
	if tx == nil || !scope.valid() || nowMS <= 0 || !claim.valid() {
		return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
	}
	senderExpiry, err := ActiveGrantExpiry(ctx, tx, nowMS, claim.RequesterID, claim.RequesterGrantID)
	if errors.Is(err, ErrGrantNotFound) {
		return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
	}
	if err != nil {
		return ClaimedSignalPreKey{}, err
	}
	code, err := resolveFriendCode(ctx, tx, scope, nowMS, claim.FriendCode, claim.RecipientID)
	if err != nil {
		return ClaimedSignalPreKey{}, err
	}
	if code.UseLimit != 1 {
		return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
	}
	if err := checkSignalPreKeyClaimAttempt(ctx, tx, scope, code.CodeID, claim); err != nil {
		return ClaimedSignalPreKey{}, err
	}

	result := ClaimedSignalPreKey{ExpiresAtMS: min(senderExpiry, code.ExpiresMS, code.GrantExpiresMS)}
	publication := SignalPreKeyPublication{ProfileID: claim.RecipientID, DeviceID: claim.RecipientDeviceID}
	err = tx.QueryRowContext(ctx, `
		SELECT p.roster_head, p.grant_id, p.ec_prekey_id, p.pq_prekey_id, p.expires_at_ms, p.proof
		FROM main.relay_signal_prekey_claims c
		JOIN main.relay_signal_prekey_publications p ON p.relay_id=c.relay_id AND p.generation_id=c.generation_id
			AND p.profile_id=c.recipient_id AND p.device_id=c.recipient_device_id AND p.ec_prekey_id=c.ec_prekey_id
		WHERE c.relay_id=? AND c.generation_id=? AND c.code_id=? AND c.recipient_device_id=?`,
		scope.RelayID, scope.GenerationID, code.CodeID, claim.RecipientDeviceID).Scan(
		&publication.RosterHead, &publication.GrantID, &publication.ECPreKeyID, &publication.PQPreKeyID,
		&publication.ExpiresAtMS, &publication.Proof)
	switch {
	case err == nil:
		if publication.ExpiresAtMS <= nowMS || publication.RosterHead != claim.RecipientRosterHead {
			return result, nil
		}
		if !publication.valid(nowMS) || publication.GrantID != code.GrantID {
			return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
		}
		result.Publication = publication
		result.ExpiresAtMS = min(result.ExpiresAtMS, publication.ExpiresAtMS)
		return result, nil
	case !errors.Is(err, sql.ErrNoRows):
		return ClaimedSignalPreKey{}, err
	}
	if checkNew != nil {
		if err := checkNew(claim.RequesterGrantID, code.GrantID); err != nil {
			return ClaimedSignalPreKey{}, err
		}
	}
	publication, err = selectUnclaimedSignalPreKey(ctx, tx, scope, nowMS, SignalPreKeyPublication{
		ProfileID: claim.RecipientID, DeviceID: claim.RecipientDeviceID, RosterHead: claim.RecipientRosterHead, GrantID: code.GrantID,
	}, code.CodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return ClaimedSignalPreKey{}, err
	}
	if !publication.valid(nowMS) {
		return ClaimedSignalPreKey{}, ErrSignalPreKeyDenied
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_signal_prekey_claims
		    (relay_id,generation_id,code_id,requester_id,requester_device_id,requester_grant_id,request_id,
		     recipient_id,recipient_device_id,ec_prekey_id)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, code.CodeID, claim.RequesterID, claim.RequesterDeviceID,
		claim.RequesterGrantID, claim.RequestID, claim.RecipientID, claim.RecipientDeviceID, publication.ECPreKeyID)
	if err != nil {
		return ClaimedSignalPreKey{}, err
	}
	return ClaimedSignalPreKey{Publication: publication,
		ExpiresAtMS: min(result.ExpiresAtMS, publication.ExpiresAtMS), Inserted: true}, nil
}

func checkSignalPreKeyClaimAttempt(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	codeID string, claim SignalPreKeyClaim) error {
	var unavailable bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM main.relay_friend_code_uses
			WHERE relay_id=? AND generation_id=? AND code_id=?
		) OR EXISTS (
			SELECT 1 FROM main.relay_friend_code_uses
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=?
		) OR EXISTS (
			SELECT 1 FROM main.relay_signal_prekey_claims
			WHERE relay_id=? AND generation_id=? AND code_id=?
			  AND (requester_id<>? OR requester_device_id<>? OR requester_grant_id<>? OR request_id<>? OR recipient_id<>?)
		) OR EXISTS (
			SELECT 1 FROM main.relay_signal_prekey_claims
			WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND code_id<>?
		)`,
		scope.RelayID, scope.GenerationID, codeID,
		scope.RelayID, scope.GenerationID, claim.RequesterID, claim.RequestID,
		scope.RelayID, scope.GenerationID, codeID, claim.RequesterID, claim.RequesterDeviceID,
		claim.RequesterGrantID, claim.RequestID, claim.RecipientID,
		scope.RelayID, scope.GenerationID, claim.RequesterID, claim.RequestID, codeID).Scan(&unavailable)
	if err == nil && unavailable {
		return ErrSignalPreKeyDenied
	}
	return err
}

func selectUnclaimedSignalPreKey(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, nowMS int64,
	row SignalPreKeyPublication, codeID string) (SignalPreKeyPublication, error) {
	var scopedExclusions string
	for _, table := range []string{ConsentSignalPreKeyClaimTable, OwnDeviceSignalPreKeyClaimTable} {
		present, err := signalPreKeyClaimTablePresent(ctx, tx, table)
		if err != nil {
			return row, err
		}
		if present {
			scopedExclusions += ` AND NOT EXISTS (
				SELECT 1 FROM main.` + table + ` c
				WHERE c.relay_id=p.relay_id AND c.generation_id=p.generation_id AND c.recipient_id=p.profile_id
				  AND c.recipient_device_id=p.device_id AND c.ec_prekey_id=p.ec_prekey_id
			)`
		}
	}
	// F6 successor continuations consume the same one-time publication pool.
	// Older databases have no successor table, so keep their query unchanged.
	present, err := signalPreKeyClaimTablePresent(ctx, tx, FriendDecisionSuccessorPreKeyTable)
	if err != nil {
		return row, err
	}
	if present {
		scopedExclusions += ` AND NOT EXISTS (
			SELECT 1 FROM main.relay_friend_decision_successor_prekeys c
			WHERE c.relay_id=p.relay_id AND c.generation_id=p.generation_id
			  AND c.successor_device_id=p.device_id
			  AND (c.ec_prekey_id=p.ec_prekey_id OR c.pq_prekey_id=p.pq_prekey_id)
		)`
	}
	err = tx.QueryRowContext(ctx, `
		SELECT p.ec_prekey_id, p.pq_prekey_id, p.expires_at_ms, p.proof
		FROM main.relay_signal_prekey_publications p
		WHERE p.relay_id=? AND p.generation_id=? AND p.profile_id=? AND p.device_id=?
		  AND p.roster_head=? AND p.grant_id=? AND p.expires_at_ms>?
		  AND NOT EXISTS (
			SELECT 1 FROM main.relay_signal_prekey_claims c
			WHERE c.relay_id=p.relay_id AND c.generation_id=p.generation_id AND c.recipient_id=p.profile_id
			  AND c.recipient_device_id=p.device_id AND c.ec_prekey_id=p.ec_prekey_id
		  )
		  AND (?='' OR NOT EXISTS (
			SELECT 1 FROM main.relay_signal_prekey_claims c
			WHERE c.relay_id=? AND c.generation_id=? AND c.code_id=?
			LIMIT 1 OFFSET ?
		  ))`+scopedExclusions+`
		ORDER BY p.ec_prekey_id
		LIMIT 1`,
		scope.RelayID, scope.GenerationID, row.ProfileID, row.DeviceID, row.RosterHead,
		row.GrantID, nowMS, codeID, scope.RelayID, scope.GenerationID, codeID, maxSignalPreKeyClaimsPerCode-1).Scan(
		&row.ECPreKeyID, &row.PQPreKeyID, &row.ExpiresAtMS, &row.Proof)
	return row, err
}
