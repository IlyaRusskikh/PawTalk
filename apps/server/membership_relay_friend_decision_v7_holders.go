package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"pawtalk/server/internal/relaypolicy"
)

// This is the exact historical decision audience, not a current delivery
// grant. The caller must hold the Host authority transaction and separately
// establish each holder's current grant, roster, Signal route and lease before
// sending. A missing signed edge fails closed; no roster snapshot is treated
// as proof that an omitted holder never existed.
func readVerifiedFriendDecisionV7Holders(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, current relaypolicy.FriendDecisionHead,
	original relayFriendRequestCommitment, genesisRaw json.RawMessage,
) ([]friendEventFenceHolder, error) {
	if origin, err := verifyCurrentFriendDecisionV7Chain(ctx, tx, scope,
		current, original, genesisRaw); err != nil || origin != 7 {
		return nil, errRelaySessionDenied
	}
	var genesis relayFriendDecisionV7Genesis
	if json.Unmarshal(genesisRaw, &genesis) != nil {
		return nil, errRelaySessionDenied
	}
	byID := map[string]string{genesis.HolderDeviceID: genesis.HolderDeviceKey}
	previous := genesis.HolderDeviceID
	for epoch := 1; epoch < current.Epoch; epoch++ {
		edge, err := relaypolicy.ReadFriendDecisionLineage(ctx, tx, scope,
			current.RequesterID, current.RequestID, epoch)
		if err != nil || edge.OriginProtocol != 7 || edge.PredecessorProtocol != 7 {
			return nil, errRelaySessionDenied
		}
		var transfer relayFriendDecisionV7Transfer
		if json.Unmarshal([]byte(edge.IntentJSON), &transfer) != nil ||
			transfer.FromEpoch != epoch || transfer.ToEpoch != epoch+1 ||
			transfer.FromDeviceID != previous || transfer.ToDeviceID == previous {
			return nil, errRelaySessionDenied
		}
		if old, exists := byID[transfer.ToDeviceID]; exists && old != transfer.ToDeviceKey {
			return nil, errRelaySessionDenied
		}
		byID[transfer.ToDeviceID] = transfer.ToDeviceKey
		previous = transfer.ToDeviceID
	}
	if previous != current.CurrentDeviceID || len(byID) < 1 || len(byID) > 17 {
		return nil, errRelaySessionDenied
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
