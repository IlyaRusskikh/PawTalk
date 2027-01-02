package main

import (
	"context"
	"database/sql"
	"encoding/json"

	"pawtalk/server/internal/relaypolicy"
)

// The v7 Client sends the exact signed genesis because the head table keeps
// its digest, not its original bytes. Every later edge is read from the
// append-only Host-projected lineage with its pinned signed roster. A missing
// F6 edge or roster cannot be inferred from the current head.
func verifyCurrentFriendDecisionV7Chain(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, current relaypolicy.FriendDecisionHead,
	original relayFriendRequestCommitment, genesisRaw json.RawMessage) (int, error) {
	if tx == nil || ctx.Err() != nil || current.Phase != "ACTIVE" ||
		current.Epoch < 1 || current.Epoch > 17 || len(genesisRaw) < 2 || len(genesisRaw) > 2048 {
		return 0, errRelaySessionDenied
	}
	var genesis relayFriendDecisionV7Genesis
	if json.Unmarshal(genesisRaw, &genesis) != nil || genesis.OriginProtocol != 7 ||
		genesis.HolderDeviceID != original.RecipientDeviceID {
		return 0, errRelaySessionDenied
	}
	roster, err := readFriendDecisionLineageRoster(ctx, tx, scope, current.RecipientID, genesis.RosterHead)
	if err != nil {
		return 0, errRelaySessionDenied
	}
	pending := relaypolicy.FriendDecisionHead{RequesterID: current.RequesterID,
		RequestID: current.RequestID, RequestDigest: current.RequestDigest,
		RecipientID: current.RecipientID, CurrentDeviceID: original.RecipientDeviceID,
		Epoch: 0, Phase: "PENDING"}
	genesisDigest, err := verifyFriendDecisionV7Genesis(genesisRaw, pending, roster,
		genesis.IssuedAtMS, min(original.ExpiresAtMS, roster.proof.Record.ExpiresMS))
	if err != nil {
		return 0, errRelaySessionDenied
	}
	if current.Epoch == 1 {
		if current.HeadDigest != genesisDigest || current.CurrentDeviceID != genesis.HolderDeviceID {
			return 0, errRelaySessionDenied
		}
		return 7, nil
	}
	frozen := relaypolicy.FriendDecisionEventFence{RequesterID: current.RequesterID,
		RequestID: current.RequestID, RequestDigest: current.RequestDigest,
		RecipientID: current.RecipientID, DecisionEpoch: 1,
		DecisionHeadDigest: genesisDigest, DecisionOriginProtocol: 7}
	if !verifyFriendEventFenceLineageToCurrent(ctx, tx, scope, frozen, original, current) {
		return 0, errRelaySessionDenied
	}
	first, err := relaypolicy.ReadFriendDecisionLineage(ctx, tx, scope,
		current.RequesterID, current.RequestID, 1)
	if err != nil || first.OriginProtocol != 7 {
		return 0, errRelaySessionDenied
	}
	var firstIntent relayFriendDecisionV7Transfer
	if json.Unmarshal([]byte(first.IntentJSON), &firstIntent) != nil ||
		firstIntent.FromDeviceID != genesis.HolderDeviceID {
		return 0, errRelaySessionDenied
	}
	last, err := relaypolicy.ReadFriendDecisionLineage(ctx, tx, scope,
		current.RequesterID, current.RequestID, current.Epoch-1)
	if err != nil || last.SuccessorHead != current.HeadDigest || last.OriginProtocol != 7 {
		return 0, errRelaySessionDenied
	}
	return last.OriginProtocol, nil
}
