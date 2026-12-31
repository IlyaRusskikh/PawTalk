package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type friendEventFenceProtectedRead struct {
	FrozenHeadDigest  string
	CurrentHeadDigest string
	AudienceDigest    string
	Phase             string
	ReceiptCount      int
	ReceiptsRoot      string
	EvidenceDigest    string
}

// The caller must first bind this read transaction to an independently
// authenticated Host CLEAN7 authority head. This function then checks the
// signed original request, pinned device keys and rosters, every decision
// proof, immutable Host-projected handoff lineage and every opaque receipt.
// It returns evidence only; live admission and Host issuer remain separate.
func inspectFriendEventFenceProtectedRead(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, requesterID, requestID, eventDigest string,
	now time.Time) (friendEventFenceProtectedRead, error) {
	var denied friendEventFenceProtectedRead
	if tx == nil || ctx.Err() != nil || now.IsZero() || !scopeValidFriendDecision(scope) {
		return denied, errFriendEventFenceEvidence
	}
	fence, err := relaypolicy.ReadFriendDecisionEventFence(ctx, tx, scope,
		requesterID, requestID, eventDigest)
	if err != nil {
		return denied, errFriendEventFenceEvidence
	}
	decision, rawOriginal, err := relaypolicy.ReadFriendDecisionCommitment(ctx, tx, scope,
		requesterID, requestID)
	if err != nil || decision.RequestDigest != fence.RequestDigest ||
		decision.RecipientID != fence.RecipientID || !validFriendDecisionSnapshot(decision) {
		return denied, errFriendEventFenceEvidence
	}
	var candidate relayFriendRequestCommitment
	if json.Unmarshal([]byte(rawOriginal), &candidate) != nil {
		return denied, errFriendEventFenceEvidence
	}
	original, originalDigest, err := verifyRelayFriendRequestCommitment(json.RawMessage(rawOriginal),
		scope, requesterID, fence.RecipientID, candidate.RecipientDeviceID,
		requestID, candidate.ExpiresAtMS)
	if err != nil || original.RequestDigest != fence.RequestDigest {
		return denied, errFriendEventFenceEvidence
	}
	originalRequesterDevice, _, err := relaypolicy.ReadFriendDecisionRequesterBasis(ctx, tx,
		scope, requesterID, requestID, fence.RecipientID)
	if err != nil || originalRequesterDevice != fence.RequesterDeviceID {
		return denied, errFriendEventFenceEvidence
	}
	holders, err := readFriendEventFencePinnedHolders(ctx, tx, scope, fence)
	if err != nil {
		return denied, errFriendEventFenceEvidence
	}
	requesterKey, err := readFriendEventFencePinnedRequester(ctx, tx, scope, fence)
	if err != nil {
		return denied, errFriendEventFenceEvidence
	}
	var finalHolder string
	chain := func(raw json.RawMessage, exact friendEventFenceScope) bool {
		if exact.DecisionHeadDigest != fence.DecisionHeadDigest ||
			exact.DecisionEpoch != fence.DecisionEpoch || exact.EventDigest != fence.EventDigest {
			return false
		}
		return verifyFriendEventFenceMixedChainHolder(ctx, tx, scope, fence, original,
			originalDigest, raw, holders, &finalHolder)
	}
	exact := friendEventFenceScope{RelayID: scope.RelayID, GenerationID: scope.GenerationID,
		RequesterProfileID: fence.RequesterID, RequesterDeviceID: fence.RequesterDeviceID,
		RecipientProfileID: fence.RecipientID, RequestID: fence.RequestID,
		RequestDigest: fence.RequestDigest, DecisionEpoch: fence.DecisionEpoch,
		DecisionHeadDigest: fence.DecisionHeadDigest, EventDigest: fence.EventDigest,
		AudienceDigest: fence.AudienceDigest}
	inspection, err := inspectFriendEventFenceEvidence([]byte(fence.EvidenceJSON), exact,
		requesterKey, holders, chain, fence.Phase, now)
	if err != nil || inspection.ReceiptsRoot != fence.ReceiptsRoot ||
		inspection.ReceiptCount != fence.ReceiptCount || finalHolder == "" ||
		(fence.Phase == "COMPLETE" && !inspection.Complete) ||
		!verifyFriendEventFenceLineageToCurrent(ctx, tx, scope, fence, original, decision) {
		return denied, errFriendEventFenceEvidence
	}
	if decision.Epoch == fence.DecisionEpoch && decision.CurrentDeviceID != finalHolder {
		return denied, errFriendEventFenceEvidence
	}
	if fence.ScopeDigest != friendEventFenceHash("pawtalk-friends-preaccept-event-fence-scope-v1\x00",
		friendEventFenceScopeJSON(exact)) {
		return denied, errFriendEventFenceEvidence
	}
	sum := sha256.Sum256([]byte(fence.EvidenceJSON))
	return friendEventFenceProtectedRead{FrozenHeadDigest: fence.DecisionHeadDigest,
		CurrentHeadDigest: decision.HeadDigest, AudienceDigest: fence.AudienceDigest,
		Phase: fence.Phase, ReceiptCount: fence.ReceiptCount,
		ReceiptsRoot: fence.ReceiptsRoot, EvidenceDigest: hex.EncodeToString(sum[:])}, nil
}

func friendEventFenceScopeJSON(scope friendEventFenceScope) []byte {
	value, _ := json.Marshal([]any{scope.RelayID, scope.GenerationID,
		scope.RequesterProfileID, scope.RequesterDeviceID, scope.RecipientProfileID,
		scope.RequestID, scope.RequestDigest, scope.DecisionEpoch,
		scope.DecisionHeadDigest, scope.EventDigest, scope.AudienceDigest})
	return value
}
