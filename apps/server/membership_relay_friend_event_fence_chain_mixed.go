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

// The wrapper labels immutable signed F6 and F7 proof bytes. Labels do not
// authorize an edge: the corresponding versioned signature verifier does.
type friendEventFenceTypedProof struct {
	OriginProtocol int             `json:"originProtocol"`
	Proof          json.RawMessage `json:"proof"`
}

type friendEventFenceTypedTransfer struct {
	OriginProtocol int             `json:"originProtocol"`
	Intent         json.RawMessage `json:"intent"`
	RequesterAck   json.RawMessage `json:"requesterAck"`
	Confirmation   json.RawMessage `json:"confirmation"`
}

type friendEventFenceMixedChain struct {
	Version   int                             `json:"version"`
	Scope     relayFriendDecisionGenesisScope `json:"scope"`
	Genesis   friendEventFenceTypedProof      `json:"genesis"`
	Transfers []friendEventFenceTypedTransfer `json:"transfers"`
	Pending   json.RawMessage                 `json:"pending"`
	Closure   json.RawMessage                 `json:"closure"`
}

// A historical read accepts only fully confirmed chains. Pending transfers
// and decision closures require their own Host lineage proof; until then they
// fail closed, including for a CLOSED event-fence tombstone.
func verifyFriendEventFenceMixedChain(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, fence relaypolicy.FriendDecisionEventFence,
	original relayFriendRequestCommitment, originalDigest string,
	raw json.RawMessage, expectedHolders []friendEventFenceHolder) bool {
	return verifyFriendEventFenceMixedChainHolder(ctx, tx, scope, fence, original,
		originalDigest, raw, expectedHolders, nil)
}

func verifyFriendEventFenceMixedChainHolder(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, fence relaypolicy.FriendDecisionEventFence,
	original relayFriendRequestCommitment, originalDigest string,
	raw json.RawMessage, expectedHolders []friendEventFenceHolder, finalHolder *string) bool {
	if tx == nil || !validHexID(originalDigest, 64) ||
		original.RequesterID != fence.RequesterID || original.RecipientID != fence.RecipientID ||
		original.RequestID != fence.RequestID || original.RequestDigest != fence.RequestDigest ||
		original.RelayID != scope.RelayID || original.GenerationID != scope.GenerationID ||
		len(raw) < 2 || len(raw) > 32768 {
		return false
	}
	var chain friendEventFenceMixedChain
	if json.Unmarshal(raw, &chain) != nil || chain.Version != 2 ||
		chain.Scope != (relayFriendDecisionGenesisScope{LocalProfileID: fence.RecipientID,
			PeerProfileID: fence.RequesterID, RequestID: fence.RequestID,
			RequestDigest: fence.RequestDigest}) || len(chain.Transfers) > 16 ||
		!bytes.Equal(chain.Pending, []byte("null")) || !bytes.Equal(chain.Closure, []byte("null")) {
		return false
	}
	canonical, err := json.Marshal(chain)
	if err != nil || !bytes.Equal(canonical, raw) {
		return false
	}
	genesis := chain.Genesis
	if genesis.OriginProtocol != 6 && genesis.OriginProtocol != 7 {
		return false
	}
	var genesisHead, genesisHolder string
	var genesisIssued int64
	if genesis.OriginProtocol == 6 {
		var proof relayFriendDecisionGenesis
		if json.Unmarshal(genesis.Proof, &proof) != nil {
			return false
		}
		genesisHead, genesisHolder, genesisIssued = proof.RosterHead, proof.HolderDeviceID, proof.IssuedAtMS
	} else {
		var proof relayFriendDecisionV7Genesis
		if json.Unmarshal(genesis.Proof, &proof) != nil {
			return false
		}
		genesisHead, genesisHolder, genesisIssued = proof.RosterHead, proof.HolderDeviceID, proof.IssuedAtMS
	}
	if genesisHolder != original.RecipientDeviceID {
		return false
	}
	roster, err := readFriendEventFencePinnedRoster(ctx, tx, scope, fence,
		fence.RecipientID, genesisHead, 1, genesis.OriginProtocol)
	if err != nil {
		return false
	}
	current := relaypolicy.FriendDecisionHead{RequesterID: fence.RequesterID,
		RequestID: fence.RequestID, RequestDigest: fence.RequestDigest,
		RecipientID: fence.RecipientID, CurrentDeviceID: genesisHolder,
		HeadDigest: originalDigest, Phase: "PENDING"}
	var digest string
	if genesis.OriginProtocol == 6 {
		digest, err = verifyRelayFriendDecisionGenesis(genesis.Proof, current, roster,
			time.UnixMilli(genesisIssued), original.ExpiresAtMS, 6)
	} else {
		digest, err = verifyFriendDecisionV7Genesis(genesis.Proof, current, roster,
			genesisIssued, original.ExpiresAtMS)
	}
	if err != nil {
		return false
	}
	current.Epoch, current.Phase, current.HeadDigest = 1, "ACTIVE", digest
	lastProtocol, lastIssued := genesis.OriginProtocol, genesisIssued
	predecessor := originalDigest
	holders := map[string]bool{genesisHolder: true}
	for _, entry := range chain.Transfers {
		if entry.OriginProtocol != 6 && entry.OriginProtocol != 7 ||
			(lastProtocol == 7 && entry.OriginProtocol == 6) ||
			len(entry.Intent) < 2 || len(entry.RequesterAck) < 2 || len(entry.Confirmation) < 2 {
			return false
		}
		var rosterHead string
		var epoch int
		var issued, ackIssued, confirmed int64
		if entry.OriginProtocol == 6 {
			var intent relayFriendDecisionTransfer
			var ack relayFriendDecisionRequesterAck
			var confirmation relayFriendDecisionTransferConfirmation
			if json.Unmarshal(entry.Intent, &intent) != nil || json.Unmarshal(entry.RequesterAck, &ack) != nil ||
				json.Unmarshal(entry.Confirmation, &confirmation) != nil {
				return false
			}
			rosterHead, epoch, issued = intent.RosterHead, intent.ToEpoch, intent.IssuedAtMS
			ackIssued, confirmed = ack.IssuedAtMS, confirmation.IssuedAtMS
		} else {
			var intent relayFriendDecisionV7Transfer
			var ack relayFriendDecisionV7RequesterAck
			var confirmation relayFriendDecisionV7Confirmation
			if json.Unmarshal(entry.Intent, &intent) != nil || json.Unmarshal(entry.RequesterAck, &ack) != nil ||
				json.Unmarshal(entry.Confirmation, &confirmation) != nil {
				return false
			}
			rosterHead, epoch, issued = intent.RosterHead, intent.ToEpoch, intent.IssuedAtMS
			ackIssued, confirmed = ack.IssuedAtMS, confirmation.IssuedAtMS
		}
		if issued < lastIssued || ackIssued < issued || confirmed < ackIssued {
			return false
		}
		roster, err := readFriendEventFencePinnedRoster(ctx, tx, scope, fence,
			fence.RecipientID, rosterHead, epoch, entry.OriginProtocol)
		if err != nil {
			return false
		}
		predecessor = current.HeadDigest
		if entry.OriginProtocol == 6 {
			transfer, transferDigest, err := verifyRelayFriendDecisionTransfer(entry.Intent,
				current, roster, issued, original.ExpiresAtMS, 6)
			if err != nil {
				return false
			}
			ackDigest, err := verifyRelayFriendDecisionRequesterAck(entry.RequesterAck,
				transfer, transferDigest, original.RequesterRoot, ackIssued)
			if err != nil {
				return false
			}
			digest, err = verifyRelayFriendDecisionConfirmation(entry.Confirmation,
				transfer, transferDigest, ackDigest, confirmed, 6)
			if err != nil {
				return false
			}
			current.Epoch, current.CurrentDeviceID = transfer.ToEpoch, transfer.ToDeviceID
		} else {
			transfer, transferDigest, err := verifyFriendDecisionV7Transfer(entry.Intent,
				current, roster, lastProtocol, issued, original.ExpiresAtMS)
			if err != nil {
				return false
			}
			ackDigest, err := verifyFriendDecisionV7RequesterAck(entry.RequesterAck,
				transfer, transferDigest, original.RequesterRoot, ackIssued)
			if err != nil {
				return false
			}
			digest, err = verifyFriendDecisionV7Confirmation(entry.Confirmation,
				transfer, transferDigest, ackDigest, confirmed)
			if err != nil {
				return false
			}
			current.Epoch, current.CurrentDeviceID = transfer.ToEpoch, transfer.ToDeviceID
		}
		current.HeadDigest = digest
		holders[current.CurrentDeviceID] = true
		lastProtocol, lastIssued = entry.OriginProtocol, confirmed
	}
	if current.Epoch != fence.DecisionEpoch || current.HeadDigest != fence.DecisionHeadDigest ||
		predecessor != fence.PredecessorHeadDigest || lastProtocol != fence.DecisionOriginProtocol ||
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
	if finalHolder != nil { *finalHolder = current.CurrentDeviceID }
	return true
}
