package main

import (
	"context"
	"database/sql"

	"pawtalk/server/internal/relaypolicy"
)

// The v6 authority projection includes every append-only exact successor
// reservation. A pending successor is admitted only after the signed requester
// ACK was Host-pinned. Historical holders need a separately verified chain;
// a reservation alone cannot prove that they ever received decision authority.
func relayFriendDecisionSuccessorObserver(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, current relaypolicy.FriendDecisionHead,
	deviceID, grantID, requesterRosterHead, recipientRosterHead string, nowMS int64) bool {
	if tx == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) || nowMS <= 0 ||
		!validHexID(deviceID, 64) || current.Epoch < 1 {
		return false
	}
	rows, err := tx.QueryContext(ctx, `SELECT epoch,decision_head_digest,operation_id,expires_at_ms
		FROM main.relay_friend_decision_successor_prekeys
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND request_digest=?
		AND successor_device_id=? AND successor_grant_id=?
		AND requester_roster_head=? AND successor_roster_head=? AND revoked_at_ms=0`,
		scope.RelayID, scope.GenerationID, current.RequesterID, current.RequestID, current.RequestDigest,
		deviceID, grantID, requesterRosterHead, recipientRosterHead)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var epoch int
		var predecessor, ack string
		var expiresAtMS int64
		if rows.Scan(&epoch, &predecessor, &ack, &expiresAtMS) != nil {
			return false
		}
		if expiresAtMS <= nowMS {
			continue
		}
		if current.Phase == "ACTIVE" && epoch == current.Epoch &&
			current.CurrentDeviceID == deviceID {
			return true
		}
		if current.Phase == "TRANSFERRING" && epoch == current.Epoch+1 &&
			predecessor == current.HeadDigest && ack == current.AckDigest && ack != "" {
			return true
		}
	}
	return false
}
