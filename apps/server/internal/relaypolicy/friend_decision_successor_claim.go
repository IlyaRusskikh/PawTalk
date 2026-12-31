package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrFriendDecisionSuccessorClaimDenied = errors.New("friend decision successor claim denied")

// SuccessorPreKeyClaim reserves a fresh one-time publication for one signed
// transfer of an original request. The caller verifies the signed chain,
// exact grants and Host head in the same authority transaction.
type SuccessorPreKeyClaim struct {
	RequesterID, RequestID, RequestDigest                 string
	Epoch                                                 int
	DecisionHeadDigest, SuccessorDeviceID                 string
	RequesterDeviceID, RequesterGrantID, SuccessorGrantID string
	RequesterRosterHead, SuccessorRosterHead, OperationID string
	SuccessorID                                           string
	ExpiresAtMS                                           int64
}

func validSuccessorClaimID(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}

func (claim SuccessorPreKeyClaim) valid(nowMS int64) bool {
	if claim.Epoch < 2 || claim.Epoch > 17 || claim.ExpiresAtMS <= nowMS ||
		claim.RequesterID == claim.SuccessorID || !validGrantID(claim.RequesterGrantID) ||
		!validGrantID(claim.SuccessorGrantID) {
		return false
	}
	for _, value := range []string{claim.RequesterID, claim.RequestID, claim.RequestDigest,
		claim.DecisionHeadDigest, claim.SuccessorID, claim.SuccessorDeviceID, claim.RequesterDeviceID,
		claim.RequesterRosterHead, claim.SuccessorRosterHead, claim.OperationID} {
		if !validSuccessorClaimID(value) {
			return false
		}
	}
	return true
}

func ClaimFriendDecisionSuccessorPreKey(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	now time.Time, claim SuccessorPreKeyClaim, checkNew CheckNewGrantWork) (ClaimedSignalPreKey, error) {
	nowMS := now.UnixMilli()
	if ctx.Err() != nil || tx == nil || !scope.valid() || !claim.valid(nowMS) ||
		requireFriendDecisionSuccessorPreKeySchema(ctx, tx) != nil {
		return ClaimedSignalPreKey{}, ErrFriendDecisionSuccessorClaimDenied
	}
	requesterUntil, err := ActiveGrantExpiry(ctx, tx, nowMS, claim.RequesterID, claim.RequesterGrantID)
	if err != nil {
		return ClaimedSignalPreKey{}, ErrFriendDecisionSuccessorClaimDenied
	}
	successorUntil, err := ActiveGrantExpiry(ctx, tx, nowMS, claim.SuccessorID, claim.SuccessorGrantID)
	if err != nil {
		return ClaimedSignalPreKey{}, ErrFriendDecisionSuccessorClaimDenied
	}
	until := min(requesterUntil, successorUntil, claim.ExpiresAtMS)
	if until <= nowMS {
		return ClaimedSignalPreKey{}, ErrFriendDecisionSuccessorClaimDenied
	}
	publication := SignalPreKeyPublication{ProfileID: claim.SuccessorID, DeviceID: claim.SuccessorDeviceID}
	var stored SuccessorPreKeyClaim
	var revoked int64
	err = tx.QueryRowContext(ctx, `SELECT request_digest,epoch,decision_head_digest,requester_device_id,
		requester_grant_id,successor_grant_id,requester_roster_head,successor_roster_head,operation_id,
		expires_at_ms,revoked_at_ms,ec_prekey_id,pq_prekey_id
		FROM main.relay_friend_decision_successor_prekeys
		WHERE relay_id=? AND generation_id=? AND requester_id=? AND request_id=? AND successor_device_id=? AND epoch=?`,
		scope.RelayID, scope.GenerationID, claim.RequesterID, claim.RequestID, claim.SuccessorDeviceID, claim.Epoch).
		Scan(&stored.RequestDigest, &stored.Epoch, &stored.DecisionHeadDigest, &stored.RequesterDeviceID,
			&stored.RequesterGrantID, &stored.SuccessorGrantID, &stored.RequesterRosterHead,
			&stored.SuccessorRosterHead, &stored.OperationID, &stored.ExpiresAtMS, &revoked,
			&publication.ECPreKeyID, &publication.PQPreKeyID)
	if err == nil {
		if revoked != 0 || stored.RequestDigest != claim.RequestDigest || stored.DecisionHeadDigest != claim.DecisionHeadDigest ||
			stored.RequesterDeviceID != claim.RequesterDeviceID || stored.RequesterGrantID != claim.RequesterGrantID ||
			stored.SuccessorGrantID != claim.SuccessorGrantID || stored.RequesterRosterHead != claim.RequesterRosterHead ||
			stored.SuccessorRosterHead != claim.SuccessorRosterHead || stored.OperationID != claim.OperationID ||
			stored.ExpiresAtMS != claim.ExpiresAtMS {
			return ClaimedSignalPreKey{}, ErrFriendDecisionSuccessorClaimDenied
		}
		err = tx.QueryRowContext(ctx, `SELECT roster_head,grant_id,expires_at_ms,proof
			FROM main.relay_signal_prekey_publications WHERE relay_id=? AND generation_id=? AND profile_id=?
			AND device_id=? AND ec_prekey_id=? AND pq_prekey_id=?`, scope.RelayID, scope.GenerationID,
			claim.SuccessorID, claim.SuccessorDeviceID, publication.ECPreKeyID, publication.PQPreKeyID).
			Scan(&publication.RosterHead, &publication.GrantID, &publication.ExpiresAtMS, &publication.Proof)
		if err != nil || publication.RosterHead != claim.SuccessorRosterHead ||
			publication.GrantID != claim.SuccessorGrantID || !publication.valid(nowMS) {
			return ClaimedSignalPreKey{}, ErrFriendDecisionSuccessorClaimDenied
		}
		return ClaimedSignalPreKey{Publication: publication,
			ExpiresAtMS: min(until, publication.ExpiresAtMS)}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ClaimedSignalPreKey{}, err
	}
	if checkNew != nil {
		if err := checkNew(claim.RequesterGrantID, claim.SuccessorGrantID); err != nil {
			return ClaimedSignalPreKey{}, err
		}
	}
	publication, err = selectUnclaimedSignalPreKey(ctx, tx, scope, nowMS,
		SignalPreKeyPublication{ProfileID: claim.SuccessorID, DeviceID: claim.SuccessorDeviceID,
			RosterHead: claim.SuccessorRosterHead, GrantID: claim.SuccessorGrantID}, "")
	if err != nil || !publication.valid(nowMS) {
		return ClaimedSignalPreKey{}, ErrFriendDecisionSuccessorClaimDenied
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_successor_prekeys
		(relay_id,generation_id,requester_id,request_id,request_digest,epoch,decision_head_digest,
		successor_device_id,requester_device_id,requester_grant_id,successor_grant_id,
		requester_roster_head,successor_roster_head,ec_prekey_id,pq_prekey_id,operation_id,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID, claim.RequesterID,
		claim.RequestID, claim.RequestDigest, claim.Epoch, claim.DecisionHeadDigest, claim.SuccessorDeviceID,
		claim.RequesterDeviceID, claim.RequesterGrantID, claim.SuccessorGrantID, claim.RequesterRosterHead,
		claim.SuccessorRosterHead, publication.ECPreKeyID, publication.PQPreKeyID, claim.OperationID, claim.ExpiresAtMS)
	if err != nil {
		return ClaimedSignalPreKey{}, err
	}
	return ClaimedSignalPreKey{Publication: publication,
		ExpiresAtMS: min(until, publication.ExpiresAtMS), Inserted: true}, nil
}
