package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"

	"pawtalk/server/internal/relaypolicy"
)

func readFriendDecisionLineageRoster(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, profileID, rosterHead string) (storedRelayRoster, error) {
	var denied storedRelayRoster
	if tx == nil || !scopeValidFriendDecision(scope) || !validHexID(profileID, 64) ||
		!validHexID(rosterHead, 64) {
		return denied, errFriendEventFenceEvidence
	}
	var encoded string
	if tx.QueryRowContext(ctx, `SELECT roster_proof_json FROM main.relay_friend_decision_roster_pins
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND roster_head=?`,
		scope.RelayID, scope.GenerationID, profileID, rosterHead).Scan(&encoded) != nil ||
		len(encoded) < 2 || len(encoded) > relayRosterProofLimit {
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

func scopeValidFriendDecision(scope relaypolicy.FriendCodeScope) bool {
	return validHexID(scope.RelayID, 64) && validHexID(scope.GenerationID, 64)
}

// Walk from the exact current Host-projected decision head to the frozen
// event head. Every edge is an immutable schema-5 row with its original signed
// proof bytes, verified under the protected pinned roster for that edge.
// This does not grant delivery; current grants and Host CLEAN7 are separate.
func verifyFriendEventFenceLineageToCurrent(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, fence relaypolicy.FriendDecisionEventFence,
	original relayFriendRequestCommitment, current relaypolicy.FriendDecisionHead) bool {
	if tx == nil || ctx.Err() != nil || current.Phase != "ACTIVE" ||
		current.RequesterID != fence.RequesterID || current.RequestID != fence.RequestID ||
		current.RequestDigest != fence.RequestDigest || current.RecipientID != fence.RecipientID ||
		current.Epoch < fence.DecisionEpoch || current.Epoch > 17 ||
		current.HeadDigest == "" || !scopeValidFriendDecision(scope) {
		return false
	}
	if current.Epoch == fence.DecisionEpoch {
		return current.HeadDigest == fence.DecisionHeadDigest
	}
	cursorHead, cursorDevice, cursorEpoch := current.HeadDigest, current.CurrentDeviceID, current.Epoch
	var successorProtocol int
	for cursorEpoch > fence.DecisionEpoch {
		edge, err := relaypolicy.ReadFriendDecisionLineage(ctx, tx, scope,
			fence.RequesterID, fence.RequestID, cursorEpoch-1)
		if err != nil || edge.RequestDigest != fence.RequestDigest ||
			edge.RecipientID != fence.RecipientID || edge.ToEpoch != cursorEpoch ||
			edge.SuccessorHead != cursorHead ||
			(successorProtocol != 0 && successorProtocol != edge.OriginProtocol) {
			return false
		}
		roster, err := readFriendDecisionLineageRoster(ctx, tx, scope, fence.RecipientID,
			edge.RosterHead)
		if err != nil {
			return false
		}
		prior := relaypolicy.FriendDecisionHead{RequesterID: fence.RequesterID,
			RequestID: fence.RequestID, RequestDigest: fence.RequestDigest,
			RecipientID: fence.RecipientID, Epoch: edge.FromEpoch,
			HeadDigest: edge.PredecessorHead, Phase: "ACTIVE"}
		var fromID, toID string
		if edge.OriginProtocol == 6 {
			var intent relayFriendDecisionTransfer
			var ack relayFriendDecisionRequesterAck
			var confirmation relayFriendDecisionTransferConfirmation
			if json.Unmarshal([]byte(edge.IntentJSON), &intent) != nil ||
				json.Unmarshal([]byte(edge.RequesterAckJSON), &ack) != nil ||
				json.Unmarshal([]byte(edge.ConfirmationJSON), &confirmation) != nil ||
				intent.RosterHead != edge.RosterHead || intent.ToEpoch != edge.ToEpoch ||
				intent.Predecessor != edge.PredecessorHead ||
				confirmation.IssuedAtMS < ack.IssuedAtMS {
				return false
			}
			fromID, toID = intent.FromDeviceID, intent.ToDeviceID
			prior.CurrentDeviceID = fromID
			transfer, transferDigest, err := verifyRelayFriendDecisionTransfer(json.RawMessage(edge.IntentJSON),
				prior, roster, intent.IssuedAtMS, original.ExpiresAtMS, 6)
			if err != nil || transferDigest != edge.TransferDigest {
				return false
			}
			ackDigest, err := verifyRelayFriendDecisionRequesterAck(json.RawMessage(edge.RequesterAckJSON),
				transfer, transferDigest, original.RequesterRoot, ack.IssuedAtMS)
			if err != nil || ackDigest != edge.RequesterAckDigest {
				return false
			}
			confirmed, err := verifyRelayFriendDecisionConfirmation(json.RawMessage(edge.ConfirmationJSON),
				transfer, transferDigest, ackDigest, confirmation.IssuedAtMS, 6)
			if err != nil || confirmed != edge.ConfirmationDigest {
				return false
			}
		} else {
			var intent relayFriendDecisionV7Transfer
			var ack relayFriendDecisionV7RequesterAck
			var confirmation relayFriendDecisionV7Confirmation
			if json.Unmarshal([]byte(edge.IntentJSON), &intent) != nil ||
				json.Unmarshal([]byte(edge.RequesterAckJSON), &ack) != nil ||
				json.Unmarshal([]byte(edge.ConfirmationJSON), &confirmation) != nil ||
				intent.RosterHead != edge.RosterHead || intent.ToEpoch != edge.ToEpoch ||
				intent.Predecessor != edge.PredecessorHead ||
				confirmation.IssuedAtMS < ack.IssuedAtMS {
				return false
			}
			fromID, toID = intent.FromDeviceID, intent.ToDeviceID
			prior.CurrentDeviceID = fromID
			transfer, transferDigest, err := verifyFriendDecisionV7Transfer(json.RawMessage(edge.IntentJSON),
				prior, roster, edge.PredecessorProtocol, intent.IssuedAtMS, original.ExpiresAtMS)
			if err != nil || transferDigest != edge.TransferDigest {
				return false
			}
			ackDigest, err := verifyFriendDecisionV7RequesterAck(json.RawMessage(edge.RequesterAckJSON),
				transfer, transferDigest, original.RequesterRoot, ack.IssuedAtMS)
			if err != nil || ackDigest != edge.RequesterAckDigest {
				return false
			}
			confirmed, err := verifyFriendDecisionV7Confirmation(json.RawMessage(edge.ConfirmationJSON),
				transfer, transferDigest, ackDigest, confirmation.IssuedAtMS)
			if err != nil || confirmed != edge.ConfirmationDigest {
				return false
			}
		}
		if toID != cursorDevice || fromID == cursorDevice ||
			edge.OriginProtocol == 6 && edge.PredecessorProtocol != 6 {
			return false
		}
		cursorHead, cursorDevice, cursorEpoch = edge.PredecessorHead, fromID, edge.FromEpoch
		successorProtocol = edge.PredecessorProtocol
	}
	return cursorHead == fence.DecisionHeadDigest && successorProtocol == fence.DecisionOriginProtocol &&
		cursorEpoch == fence.DecisionEpoch
}
