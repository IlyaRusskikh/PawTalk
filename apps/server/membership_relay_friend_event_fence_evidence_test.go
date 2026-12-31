package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFriendEventFenceEvidenceRequiresTrustedKeysAndCompleteReceipts(t *testing.T) {
	now := time.UnixMilli(1800000000001)
	requester := ed25519.NewKeyFromSeed(bytesRepeated(0x11, 32))
	holder := ed25519.NewKeyFromSeed(bytesRepeated(0x22, 32))
	requesterKey := base64.RawURLEncoding.EncodeToString(requester.Public().(ed25519.PublicKey))
	holderKey := base64.RawURLEncoding.EncodeToString(holder.Public().(ed25519.PublicKey))
	holderID := publicKeyID(holder.Public().(ed25519.PublicKey))
	id := func(n byte) string { return strings.Repeat("0", 63) + string("0123456789abcdef"[n]) }
	holdersJSON, _ := json.Marshal([]string{holderID})
	scope := friendEventFenceScope{RelayID: id(1), GenerationID: id(2), RequesterProfileID: id(3),
		RequesterDeviceID:  publicKeyID(requester.Public().(ed25519.PublicKey)),
		RecipientProfileID: id(4), RequestID: id(5), RequestDigest: id(6),
		DecisionEpoch: 1, DecisionHeadDigest: id(7), EventDigest: id(8),
		AudienceDigest: friendEventFenceHash("pawtalk-friends-preaccept-event-fence-audience-v1\x00", holdersJSON)}
	scopeJSON, _ := json.Marshal([]any{scope.RelayID, scope.GenerationID, scope.RequesterProfileID,
		scope.RequesterDeviceID, scope.RecipientProfileID, scope.RequestID, scope.RequestDigest,
		scope.DecisionEpoch, scope.DecisionHeadDigest, scope.EventDigest, scope.AudienceDigest})
	commitment := friendEventFenceRequesterCommitment{Version: 1,
		ScopeDigest: friendEventFenceHash("pawtalk-friends-preaccept-event-fence-scope-v1\x00", scopeJSON),
		EventDigest: scope.EventDigest, AudienceDigest: scope.AudienceDigest,
		DecisionHeadDigest: scope.DecisionHeadDigest, RequesterDeviceID: scope.RequesterDeviceID,
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000010000}
	frame, _ := signatureFrame("pawtalk-friends-preaccept-event-fence-requester-v1", "1",
		commitment.ScopeDigest, commitment.EventDigest, commitment.AudienceDigest,
		commitment.DecisionHeadDigest, commitment.RequesterDeviceID, "1800000000000", "1800000010000")
	commitment.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(requester, frame))
	evidence := friendEventFenceEvidence{Version: 1, RequesterCommitment: commitment,
		DecisionChain: json.RawMessage(`{"version":1}`),
		Holders:       []friendEventFenceHolder{{DeviceID: holderID, DeviceKey: holderKey}}}
	encode := func() []byte {
		raw, err := json.Marshal(evidence)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	trusted := []friendEventFenceHolder{{DeviceID: holderID, DeviceKey: holderKey}}
	chainOK := func(raw json.RawMessage, got friendEventFenceScope) bool {
		return string(raw) == `{"version":1}` && got == scope
	}
	inspect := func(phase string, raw []byte, key string, check func(json.RawMessage, friendEventFenceScope) bool) (friendEventFenceInspection, error) {
		return inspectFriendEventFenceEvidence(raw, scope, key, trusted, check, phase, now)
	}
	pending, err := inspect("PENDING", encode(), requesterKey, chainOK)
	if err != nil || pending.ReceiptsRoot != "829ec6561a66699a9de963798973e143f8431afb42df5c98f631bf941f4c5a3b" || pending.ReceiptCount != 0 || pending.Complete {
		t.Fatal("canonical pending evidence rejected", err, pending)
	}
	if _, err := inspect("COMPLETE", encode(), requesterKey, chainOK); err == nil {
		t.Fatal("incomplete holder set accepted")
	}
	if _, err := inspect("PENDING", encode(), holderKey, chainOK); err == nil {
		t.Fatal("self-declared requester key accepted")
	}
	if _, err := inspect("PENDING", encode(), requesterKey, nil); err == nil {
		t.Fatal("unverified decision chain accepted")
	}
	receipt := friendEventFenceReceipt{Version: 1, ScopeDigest: commitment.ScopeDigest,
		RecipientDeviceID: holderID, EventID: id(10), ReceiptID: id(11),
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000010000}
	frame, _ = signatureFrame("pawtalk-friends-preaccept-event-fence-receipt-v1",
		receipt.ScopeDigest, receipt.RecipientDeviceID, receipt.EventID, receipt.ReceiptID,
		"1800000000000", "1800000010000")
	receipt.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holder, frame))
	evidence.Holders[0].Receipt = &receipt
	complete, err := inspect("COMPLETE", encode(), requesterKey, chainOK)
	if err != nil || complete.ReceiptCount != 1 || !complete.Complete ||
		complete.ReceiptsRoot == pending.ReceiptsRoot {
		t.Fatal("signed complete evidence rejected", err, complete)
	}
	afterExpiry := time.UnixMilli(1800000010001)
	if _, err := inspectFriendEventFenceEvidence(encode(), scope, requesterKey, trusted,
		chainOK, "CLOSED", afterExpiry); err != nil {
		t.Fatal("durable CLOSED tombstone lost after expiry", err)
	}
	if _, err := inspectFriendEventFenceEvidence(encode(), scope, requesterKey, trusted,
		chainOK, "PENDING", afterExpiry); err == nil {
		t.Fatal("expired CLOSED evidence reopened as PENDING")
	}
	if _, err := inspectFriendEventFenceEvidence(encode(), scope, requesterKey, trusted,
		chainOK, "COMPLETE", afterExpiry); err == nil {
		t.Fatal("expired CLOSED evidence reopened as COMPLETE")
	}
	evidence.Holders[0].Receipt.EventID = id(12)
	if _, err := inspect("COMPLETE", encode(), requesterKey, chainOK); err == nil {
		t.Fatal("mutated signed receipt accepted")
	}
	// A canonical outer object is required; JSON with reordered fields is denied.
	evidence.Holders[0].Receipt.EventID = id(10)
	reordered := []byte(`{"holders":` + string(mustJSON(t, evidence.Holders)) + `,"version":1,"requesterCommitment":` +
		string(mustJSON(t, evidence.RequesterCommitment)) + `,"decisionChain":{"version":1}}`)
	if _, err := inspect("COMPLETE", reordered, requesterKey, chainOK); err == nil {
		t.Fatal("reordered evidence accepted")
	}
	if sum := sha256.Sum256([]byte(friendEventFencePartialDomain + "[]")); hex.EncodeToString(sum[:]) != pending.ReceiptsRoot {
		t.Fatal("empty root domain mismatch")
	}
}

func bytesRepeated(value byte, n int) []byte {
	result := make([]byte, n)
	for i := range result {
		result[i] = value
	}
	return result
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
