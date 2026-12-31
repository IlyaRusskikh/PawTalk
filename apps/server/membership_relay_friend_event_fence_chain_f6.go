package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type friendEventFenceF6Transfer struct {
	Intent       json.RawMessage `json:"intent"`
	RequesterAck json.RawMessage `json:"requesterAck"`
	Confirmation json.RawMessage `json:"confirmation"`
}

type friendEventFenceF6Chain struct {
	Version   int                             `json:"version"`
	Scope     relayFriendDecisionGenesisScope `json:"scope"`
	Genesis   json.RawMessage                 `json:"genesis"`
	Transfers []friendEventFenceF6Transfer    `json:"transfers"`
	Pending   json.RawMessage                 `json:"pending"`
	Closure   json.RawMessage                 `json:"closure"`
}

func readFriendEventFencePinnedRoster(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, fence relaypolicy.FriendDecisionEventFence,
	profileID, rosterHead string, epoch, originProtocol int) (storedRelayRoster, error) {
	var denied storedRelayRoster
	if tx == nil || !validHexID(profileID, 64) || !validHexID(rosterHead, 64) ||
		epoch < 1 || epoch > 17 || (originProtocol != 6 && originProtocol != 7) {
		return denied, errFriendEventFenceEvidence
	}
	var encoded string
	err := tx.QueryRowContext(ctx, `SELECT p.roster_proof_json
		FROM main.relay_friend_decision_roster_refs AS r
		JOIN main.relay_friend_decision_roster_pins AS p
		ON p.relay_id=r.relay_id AND p.generation_id=r.generation_id
		AND p.profile_id=r.profile_id AND p.roster_head=r.roster_head
		WHERE r.relay_id=? AND r.generation_id=? AND r.requester_id=? AND r.request_id=?
		AND r.event_digest=? AND r.profile_id=? AND r.roster_head=?
		AND r.decision_epoch=? AND r.origin_protocol=? LIMIT 1`,
		scope.RelayID, scope.GenerationID, fence.RequesterID, fence.RequestID,
		fence.EventDigest, profileID, rosterHead, epoch, originProtocol).Scan(&encoded)
	if err != nil || len(encoded) < 2 || len(encoded) > relayRosterProofLimit {
		return denied, errFriendEventFenceEvidence
	}
	var proof relayRosterProof
	if json.Unmarshal([]byte(encoded), &proof) != nil {
		return denied, errFriendEventFenceEvidence
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, []byte(encoded)) {
		return denied, errFriendEventFenceEvidence
	}
	verified, err := verifyRelayRoster(proof)
	if err != nil || verified.profileID != profileID || verified.head != rosterHead {
		return denied, errFriendEventFenceEvidence
	}
	return storedRelayRoster{verifiedRelayRoster: verified}, nil
}

// Historical F6 links remain F6; no new v7 signature is interpreted through
// this path. The original commitment and pinned roster refs are Host-projected
// inputs. Synthetic verification time is each signed link's own timestamp,
// allowing a durable CLOSED tombstone to survive expiry without admitting a
// new message at that historical time.
func verifyFriendEventFenceHistoricalF6Chain(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, fence relaypolicy.FriendDecisionEventFence,
	original relayFriendRequestCommitment, originalDigest string,
	raw json.RawMessage, expectedHolders []friendEventFenceHolder) bool {
	if tx == nil || fence.DecisionOriginProtocol != 6 || !validHexID(originalDigest, 64) ||
		original.RequesterID != fence.RequesterID || original.RecipientID != fence.RecipientID ||
		original.RequestID != fence.RequestID || original.RequestDigest != fence.RequestDigest ||
		original.RelayID != scope.RelayID || original.GenerationID != scope.GenerationID ||
		len(raw) < 2 || len(raw) > 32768 {
		return false
	}
	var record friendEventFenceF6Chain
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 ||
		record.Scope != (relayFriendDecisionGenesisScope{LocalProfileID: fence.RecipientID,
			PeerProfileID: fence.RequesterID, RequestID: fence.RequestID,
			RequestDigest: fence.RequestDigest}) ||
		len(record.Genesis) < 2 || len(record.Transfers) > 16 ||
		!bytes.Equal(record.Pending, []byte("null")) ||
		!bytes.Equal(record.Closure, []byte("null")) {
		return false
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return false
	}
	var genesis relayFriendDecisionGenesis
	if json.Unmarshal(record.Genesis, &genesis) != nil || genesis.HolderDeviceID != original.RecipientDeviceID {
		return false
	}
	roster, err := readFriendEventFencePinnedRoster(ctx, tx, scope, fence,
		fence.RecipientID, genesis.RosterHead, 1, 6)
	if err != nil {
		return false
	}
	pending := relaypolicy.FriendDecisionHead{RequesterID: fence.RequesterID, RequestID: fence.RequestID,
		RequestDigest: fence.RequestDigest, RecipientID: fence.RecipientID,
		CurrentDeviceID: genesis.HolderDeviceID, Epoch: 0, HeadDigest: originalDigest,
		Phase: "PENDING"}
	genesisDigest, err := verifyRelayFriendDecisionGenesis(record.Genesis, pending, roster,
		time.UnixMilli(genesis.IssuedAtMS), original.ExpiresAtMS, 6)
	if err != nil {
		return false
	}
	current := pending
	current.Epoch, current.Phase, current.HeadDigest = 1, "ACTIVE", genesisDigest
	holders := map[string]bool{genesis.HolderDeviceID: true}
	lastAtMS := genesis.IssuedAtMS
	for _, entry := range record.Transfers {
		var intent relayFriendDecisionTransfer
		var ack relayFriendDecisionRequesterAck
		var confirmation relayFriendDecisionTransferConfirmation
		if json.Unmarshal(entry.Intent, &intent) != nil ||
			json.Unmarshal(entry.RequesterAck, &ack) != nil ||
			json.Unmarshal(entry.Confirmation, &confirmation) != nil ||
			intent.IssuedAtMS < lastAtMS || len(entry.Intent) < 2 ||
			len(entry.RequesterAck) < 2 || len(entry.Confirmation) < 2 {
			return false
		}
		roster, err := readFriendEventFencePinnedRoster(ctx, tx, scope, fence,
			fence.RecipientID, intent.RosterHead, intent.ToEpoch, 6)
		if err != nil {
			return false
		}
		transfer, transferDigest, err := verifyRelayFriendDecisionTransfer(entry.Intent, current,
			roster, intent.IssuedAtMS, original.ExpiresAtMS, 6)
		if err != nil || transfer.ToEpoch != current.Epoch+1 {
			return false
		}
		ackDigest, err := verifyRelayFriendDecisionRequesterAck(entry.RequesterAck, transfer,
			transferDigest, original.RequesterRoot, ack.IssuedAtMS)
		if err != nil {
			return false
		}
		confirmedDigest, err := verifyRelayFriendDecisionConfirmation(entry.Confirmation, transfer,
			transferDigest, ackDigest, confirmation.IssuedAtMS, 6)
		if err != nil || confirmation.IssuedAtMS < ack.IssuedAtMS {
			return false
		}
		current.Epoch, current.CurrentDeviceID = transfer.ToEpoch, transfer.ToDeviceID
		current.HeadDigest = confirmedDigest
		holders[transfer.ToDeviceID] = true
		lastAtMS = confirmation.IssuedAtMS
	}
	if current.Epoch != fence.DecisionEpoch || current.HeadDigest != fence.DecisionHeadDigest ||
		len(holders) != len(expectedHolders) {
		return false
	}
	ids := make([]string, 0, len(holders))
	for id := range holders {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i, id := range ids {
		if expectedHolders[i].DeviceID != id {
			return false
		}
	}
	return true
}
