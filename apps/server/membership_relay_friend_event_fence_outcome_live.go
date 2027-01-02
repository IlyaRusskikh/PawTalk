package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// Private F7 result path. The existing one-use Host challenge and three
// protected SQL reads still run unchanged. The wrapper requires the Host's
// signed COMPLETE artifact in addition to the authenticated runtime MAC.
func exchangeFriendEventFenceLiveProtectedOutcome(ctx context.Context, binding relayHostBinding,
	scope relayCommunityAuthorityScope, head relayHostAuthorityHead,
	lineage *relayFriendDecisionHostLineage, requesterID, requestID, eventDigest, clientNonce string,
	secret [32]byte, hostPublic ed25519.PublicKey, clock func() time.Time,
	read func() (friendEventFenceProtectedRead, error),
	exchange exchangeFriendEventFenceHost) (friendEventFenceProtectedRead, friendEventFenceOutcome, error) {
	var deniedRead friendEventFenceProtectedRead
	var deniedOutcome friendEventFenceOutcome
	if ctx == nil || len(hostPublic) != ed25519.PublicKeySize || clock == nil || exchange == nil ||
		!validHexID(clientNonce, 64) {
		return deniedRead, deniedOutcome, errFriendEventFenceOutcome
	}
	var signed friendEventFenceOutcome
	var observed bool
	wrapped := func(call context.Context, request []byte) ([]byte, error) {
		var operation struct {
			Operation string `json:"operation"`
		}
		if json.Unmarshal(request, &operation) != nil {
			return nil, errFriendEventFenceOutcome
		}
		reply, err := exchange(call, request)
		if err != nil || operation.Operation != friendEventFenceLiveFinishOperation {
			return reply, err
		}
		if observed || len(reply) < 2 || len(reply) > friendEventFenceHostFrameLimit {
			return nil, errFriendEventFenceOutcome
		}
		fields, err := decodeRelayDenyPolicyObject(reply,
			"version", "nonce", "challenge", "evidenceDigest", "mac", "outcome")
		if err != nil {
			return nil, errFriendEventFenceOutcome
		}
		if json.Unmarshal(fields["outcome"], &signed) != nil {
			return nil, errFriendEventFenceOutcome
		}
		canonical, err := json.Marshal(signed)
		if err != nil || !bytes.Equal(canonical, fields["outcome"]) ||
			!signed.verify(hostPublic, clock().UnixMilli()) {
			return nil, errFriendEventFenceOutcome
		}
		var finish struct {
			Request friendEventFenceLiveFrame `json:"request"`
		}
		if json.Unmarshal(request, &finish) != nil || signed.Scope != scope || signed.Head != head ||
			!sameFriendEventFenceOutcomeLineage(signed.Lineage, lineage) ||
			signed.RequesterID != requesterID || signed.RequestID != requestID ||
			signed.EventDigest != eventDigest || signed.ClientNonce != clientNonce ||
			finish.Request.Nonce != clientNonce ||
			signed.DecisionHeadDigest != finish.Request.DecisionHeadDigest ||
			signed.CurrentDecisionHeadDigest != finish.Request.CurrentDecisionHeadDigest ||
			signed.AudienceDigest != finish.Request.AudienceDigest ||
			finish.Request.ReceiptCount == nil ||
			signed.ReceiptCount != *finish.Request.ReceiptCount ||
			signed.ReceiptsRoot != finish.Request.ReceiptsRoot ||
			signed.EvidenceDigest != finish.Request.EvidenceDigest {
			return nil, errFriendEventFenceOutcome
		}
		// Marshal the old fixed response shape so the ordinary MAC and exact
		// challenge checks continue to run in the existing reader.
		var base friendEventFenceLiveFinishResponse
		if json.Unmarshal(reply, &base) != nil {
			return nil, errFriendEventFenceOutcome
		}
		stripped, err := json.Marshal(base)
		if err != nil {
			return nil, errFriendEventFenceOutcome
		}
		observed = true
		return stripped, nil
	}
	verified, err := exchangeFriendEventFenceLiveProtectedNonce(ctx, binding, scope, head, lineage,
		requesterID, requestID, eventDigest, clientNonce, secret, clock, read, wrapped)
	if err != nil || !observed || verified.Phase != "COMPLETE" ||
		signed.DecisionHeadDigest != verified.FrozenHeadDigest ||
		signed.CurrentDecisionHeadDigest != verified.CurrentHeadDigest ||
		signed.AudienceDigest != verified.AudienceDigest ||
		signed.ReceiptCount != verified.ReceiptCount ||
		signed.ReceiptsRoot != verified.ReceiptsRoot ||
		signed.EvidenceDigest != verified.EvidenceDigest {
		return deniedRead, deniedOutcome, errFriendEventFenceOutcome
	}
	return verified, signed, nil
}

func sameFriendEventFenceOutcomeLineage(a, b *relayFriendDecisionHostLineage) bool {
	return a != nil && b != nil && *a == *b
}
