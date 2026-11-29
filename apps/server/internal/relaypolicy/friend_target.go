package relaypolicy

import (
	"context"
	"database/sql"
	"time"
)

type FriendTargetWindow struct {
	RecipientDeviceID string // Set when this exact attempt already consumed the code.
	IssuedNotBeforeMS int64
	ExpiresAtMS       int64
}

// ReadFriendTarget authorizes an addressed first-contact lookup without
// allocating a prekey or consuming a code. The caller has already verified the
// sender session and the recipient roster in the same snapshot. A consumed
// code is only visible to its exactly addressed attempt.
func ReadFriendTarget(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	claim SignalPreKeyClaim) (FriendTargetWindow, error) {
	if tx == nil || !scope.valid() || now.UnixMilli() <= 0 || !claim.validTarget(true) {
		return FriendTargetWindow{}, ErrFriendCodeUnavailable
	}
	nowMS := now.UnixMilli()
	senderExpiry, err := friendCodeIssuerExpiry(ctx, tx, nowMS, claim.RequesterID, claim.RequesterGrantID)
	if err != nil {
		return FriendTargetWindow{}, err
	}
	code, err := resolveFriendCode(ctx, tx, scope, nowMS, claim.FriendCode, claim.RecipientID)
	if err != nil {
		return FriendTargetWindow{}, err
	}
	if code.UseLimit != 1 {
		return FriendTargetWindow{}, ErrFriendCodeUnavailable
	}
	window := FriendTargetWindow{IssuedNotBeforeMS: code.IssuedMS,
		ExpiresAtMS: min(senderExpiry, code.ExpiresMS, code.GrantExpiresMS)}
	device, until, err := readFriendTargetUse(ctx, tx, scope, nowMS, code.CodeID, claim)
	if err != nil {
		return FriendTargetWindow{}, err
	}
	if device == "" {
		if err := checkSignalPreKeyClaimAttempt(ctx, tx, scope, code.CodeID, claim); err != nil {
			return FriendTargetWindow{}, err
		}
		return window, nil
	}
	if err := verifyFriendRequestClaim(ctx, tx, scope, nowMS, code, FriendCodeUse{
		RequesterID: claim.RequesterID, RequesterDeviceID: claim.RequesterDeviceID, RequesterGrantID: claim.RequesterGrantID,
		RecipientID: claim.RecipientID, RecipientDeviceID: device, RecipientRosterHead: claim.RecipientRosterHead,
		RequestID: claim.RequestID, RequirePreKeyClaim: true,
	}, true); err != nil {
		return FriendTargetWindow{}, err
	}
	window.RecipientDeviceID = device
	window.ExpiresAtMS = min(window.ExpiresAtMS, until)
	return window, nil
}

func readFriendTargetUse(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, nowMS int64,
	codeID string, claim SignalPreKeyClaim) (string, int64, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT u.code_id, u.requester_id, u.request_id, u.expires_at_ms,
			COALESCE(a.recipient_id, ''), COALESCE(a.recipient_device_id, ''),
			COALESCE(a.requester_device_id, ''), COALESCE(a.requester_grant_id, '')
		FROM main.relay_friend_code_uses u
		LEFT JOIN main.relay_friend_request_reservations r USING (relay_id, generation_id, requester_id, request_id)
		LEFT JOIN main.relay_friend_request_addresses a
			ON a.relay_id=r.relay_id AND a.generation_id=r.generation_id AND a.requester_id=r.requester_id
				AND a.request_id=r.request_id AND a.recipient_id=r.recipient_id
		WHERE u.relay_id=? AND u.generation_id=? AND (u.code_id=? OR (u.requester_id=? AND u.request_id=?))
		LIMIT 2`, scope.RelayID, scope.GenerationID, codeID, claim.RequesterID, claim.RequestID)
	if err != nil {
		return "", 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		return "", 0, rows.Err()
	}
	var usedCode, requester, request, recipient, targetDevice, senderDevice, senderGrant string
	var expires int64
	if err := rows.Scan(&usedCode, &requester, &request, &expires, &recipient, &targetDevice, &senderDevice, &senderGrant); err != nil {
		return "", 0, err
	}
	if usedCode != codeID || requester != claim.RequesterID || request != claim.RequestID || expires <= nowMS ||
		recipient != claim.RecipientID || targetDevice == "" || (claim.RecipientDeviceID != "" && targetDevice != claim.RecipientDeviceID) ||
		senderDevice != claim.RequesterDeviceID || senderGrant != claim.RequesterGrantID || rows.Next() {
		return "", 0, ErrFriendCodeUnavailable
	}
	return targetDevice, expires, rows.Err()
}
