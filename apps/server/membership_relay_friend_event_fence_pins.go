package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"pawtalk/server/internal/relaypolicy"
)

// The source is Host-projected schema-5 state, not evidence_json. Every pin is
// a signed roster proof. A stale or missing proof fails closed even if the
// evidence claims the same device key. The caller must additionally verify
// exact decision-chain ancestry and the current Host authority head.
func readFriendEventFencePinnedHolders(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, fence relaypolicy.FriendDecisionEventFence,
) ([]friendEventFenceHolder, error) {
	if tx == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		ctx.Err() != nil || fence.AudienceCount < 1 ||
		fence.AudienceCount > 17 {
		return nil, errFriendEventFenceEvidence
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.device_id,r.device_key,r.profile_id,r.roster_head,
		r.origin_protocol,r.decision_epoch,p.roster_proof_json
		FROM main.relay_friend_decision_roster_refs AS r
		JOIN main.relay_friend_decision_roster_pins AS p
		ON p.relay_id=r.relay_id AND p.generation_id=r.generation_id
		AND p.profile_id=r.profile_id AND p.roster_head=r.roster_head
		WHERE r.relay_id=? AND r.generation_id=? AND r.requester_id=?
		AND r.request_id=? AND r.event_digest=? AND r.profile_id=?
		AND r.decision_epoch<=?
		ORDER BY r.decision_epoch,r.device_id,r.roster_head LIMIT 290`,
		scope.RelayID, scope.GenerationID, fence.RequesterID, fence.RequestID,
		fence.EventDigest, fence.RecipientID, fence.DecisionEpoch)
	if err != nil {
		return nil, errFriendEventFenceEvidence
	}
	defer rows.Close()
	byID := make(map[string]string, fence.AudienceCount)
	count := 0
	for rows.Next() {
		count++
		// A holder can be pinned under a new signed roster head at each of
		// the 17 bounded epochs. Cardinality applies to unique devices, not
		// immutable provenance references.
		if count > 17*17 {
			return nil, errFriendEventFenceEvidence
		}
		var deviceID, deviceKey, profileID, rosterHead, encoded string
		var origin, epoch int
		if rows.Scan(&deviceID, &deviceKey, &profileID, &rosterHead, &origin, &epoch, &encoded) != nil ||
			profileID != fence.RecipientID || epoch < 1 || epoch > fence.DecisionEpoch ||
			(origin != 6 && origin != 7) || len(encoded) < 2 || len(encoded) > relayRosterProofLimit {
			return nil, errFriendEventFenceEvidence
		}
		var proof relayRosterProof
		if json.Unmarshal([]byte(encoded), &proof) != nil {
			return nil, errFriendEventFenceEvidence
		}
		canonical, err := json.Marshal(proof)
		if err != nil || !bytes.Equal(canonical, []byte(encoded)) {
			return nil, errFriendEventFenceEvidence
		}
		verified, err := verifyRelayRoster(proof)
		if err != nil || verified.profileID != profileID || verified.head != rosterHead ||
			!slices.ContainsFunc(proof.Record.Devices, func(entry relayRosterDevice) bool {
				return entry.DeviceID == deviceID && entry.DeviceKey == deviceKey
			}) {
			return nil, errFriendEventFenceEvidence
		}
		if old, found := byID[deviceID]; found && old != deviceKey {
			return nil, errFriendEventFenceEvidence
		}
		byID[deviceID] = deviceKey
	}
	if rows.Err() != nil || len(byID) != fence.AudienceCount {
		return nil, errFriendEventFenceEvidence
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	holders := make([]friendEventFenceHolder, len(ids))
	for index, id := range ids {
		holders[index] = friendEventFenceHolder{DeviceID: id, DeviceKey: byID[id]}
	}
	return holders, nil
}

func readFriendEventFencePinnedRequester(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, fence relaypolicy.FriendDecisionEventFence,
) (string, error) {
	if tx == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		ctx.Err() != nil || !validHexID(fence.RequesterDeviceID, 64) {
		return "", errFriendEventFenceEvidence
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.device_key,r.roster_head,p.roster_proof_json
		FROM main.relay_friend_decision_roster_refs AS r
		JOIN main.relay_friend_decision_roster_pins AS p
		ON p.relay_id=r.relay_id AND p.generation_id=r.generation_id
		AND p.profile_id=r.profile_id AND p.roster_head=r.roster_head
		WHERE r.relay_id=? AND r.generation_id=? AND r.requester_id=?
		AND r.request_id=? AND r.event_digest=? AND r.profile_id=? AND r.device_id=?
		LIMIT 18`, scope.RelayID, scope.GenerationID, fence.RequesterID, fence.RequestID,
		fence.EventDigest, fence.RequesterID, fence.RequesterDeviceID)
	if err != nil {
		return "", errFriendEventFenceEvidence
	}
	defer rows.Close()
	var key string
	count := 0
	for rows.Next() {
		count++
		if count > 17 {
			return "", errFriendEventFenceEvidence
		}
		var candidate, head, encoded string
		if rows.Scan(&candidate, &head, &encoded) != nil ||
			len(encoded) < 2 || len(encoded) > relayRosterProofLimit ||
			(key != "" && key != candidate) {
			return "", errFriendEventFenceEvidence
		}
		var proof relayRosterProof
		if json.Unmarshal([]byte(encoded), &proof) != nil {
			return "", errFriendEventFenceEvidence
		}
		canonical, err := json.Marshal(proof)
		if err != nil || !bytes.Equal(canonical, []byte(encoded)) {
			return "", errFriendEventFenceEvidence
		}
		verified, err := verifyRelayRoster(proof)
		if err != nil || verified.profileID != fence.RequesterID || verified.head != head ||
			!slices.ContainsFunc(proof.Record.Devices, func(entry relayRosterDevice) bool {
				return entry.DeviceID == fence.RequesterDeviceID && entry.DeviceKey == candidate
			}) {
			return "", errFriendEventFenceEvidence
		}
		key = candidate
	}
	if rows.Err() != nil || count == 0 {
		return "", errFriendEventFenceEvidence
	}
	return key, nil
}
