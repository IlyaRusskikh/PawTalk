package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

var errFriendEventFenceEvidence = errors.New("friend event fence evidence denied")

const friendEventFencePartialDomain = "pawtalk-friends-preaccept-event-fence-partial-receipts-v1\x00"

type friendEventFenceScope struct {
	RelayID, GenerationID, RequesterProfileID, RequesterDeviceID string
	RecipientProfileID, RequestID, RequestDigest                 string
	DecisionEpoch                                                int
	DecisionHeadDigest, EventDigest, AudienceDigest              string
}

type friendEventFenceRequesterCommitment struct {
	Version            int    `json:"version"`
	ScopeDigest        string `json:"scopeDigest"`
	EventDigest        string `json:"eventDigest"`
	AudienceDigest     string `json:"audienceDigest"`
	DecisionHeadDigest string `json:"decisionHeadDigest"`
	RequesterDeviceID  string `json:"requesterDeviceId"`
	IssuedAtMS         int64  `json:"issuedAtMs"`
	ExpiresAtMS        int64  `json:"expiresAtMs"`
	Signature          string `json:"signature"`
}

type friendEventFenceReceipt struct {
	Version           int    `json:"version"`
	ScopeDigest       string `json:"scopeDigest"`
	RecipientDeviceID string `json:"recipientDeviceId"`
	EventID           string `json:"eventId"`
	ReceiptID         string `json:"receiptId"`
	IssuedAtMS        int64  `json:"issuedAtMs"`
	ExpiresAtMS       int64  `json:"expiresAtMs"`
	Signature         string `json:"signature"`
}

type friendEventFenceHolder struct {
	DeviceID  string                   `json:"deviceId"`
	DeviceKey string                   `json:"deviceKey"`
	Receipt   *friendEventFenceReceipt `json:"receipt"`
}

type friendEventFenceEvidence struct {
	Version             int                                 `json:"version"`
	RequesterCommitment friendEventFenceRequesterCommitment `json:"requesterCommitment"`
	DecisionChain       json.RawMessage                     `json:"decisionChain"`
	Holders             []friendEventFenceHolder            `json:"holders"`
}

type friendEventFenceInspection struct {
	ReceiptsRoot string
	ReceiptCount int
	Complete     bool
}

// These inputs must come from the protected original request and verified
// historical roster. The decision-chain callback must verify every signed
// predecessor and the current Host head; this codec alone grants no route.
func inspectFriendEventFenceEvidence(raw []byte, scope friendEventFenceScope,
	trustedRequesterKey string, historicalHolders []friendEventFenceHolder,
	verifyDecisionChain func(json.RawMessage, friendEventFenceScope) bool,
	phase string, now time.Time) (friendEventFenceInspection, error) {
	var denied friendEventFenceInspection
	if len(raw) < 2 || len(raw) > 32768 || now.IsZero() ||
		verifyDecisionChain == nil || (phase != "PENDING" && phase != "COMPLETE" && phase != "CLOSED") ||
		len(historicalHolders) < 1 || len(historicalHolders) > 17 {
		return denied, errFriendEventFenceEvidence
	}
	var evidence friendEventFenceEvidence
	if json.Unmarshal(raw, &evidence) != nil || evidence.Version != 1 ||
		len(evidence.Holders) != len(historicalHolders) || len(evidence.DecisionChain) < 2 {
		return denied, errFriendEventFenceEvidence
	}
	canonical, err := json.Marshal(evidence)
	if err != nil || !bytes.Equal(canonical, raw) || !verifyDecisionChain(evidence.DecisionChain, scope) {
		return denied, errFriendEventFenceEvidence
	}
	ids := make([]string, len(evidence.Holders))
	for i, holder := range evidence.Holders {
		if holder.DeviceID != historicalHolders[i].DeviceID ||
			holder.DeviceKey != historicalHolders[i].DeviceKey ||
			!validHexID(holder.DeviceID, 64) ||
			(i > 0 && holder.DeviceID <= evidence.Holders[i-1].DeviceID) {
			return denied, errFriendEventFenceEvidence
		}
		key, err := friendEventFencePublicKey(holder.DeviceKey, holder.DeviceID)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return denied, errFriendEventFenceEvidence
		}
		ids[i] = holder.DeviceID
	}
	audienceJSON, err := json.Marshal(ids)
	if err != nil || friendEventFenceHash("pawtalk-friends-preaccept-event-fence-audience-v1\x00", audienceJSON) != scope.AudienceDigest {
		return denied, errFriendEventFenceEvidence
	}
	scopeJSON, err := json.Marshal([]any{scope.RelayID, scope.GenerationID,
		scope.RequesterProfileID, scope.RequesterDeviceID, scope.RecipientProfileID,
		scope.RequestID, scope.RequestDigest, scope.DecisionEpoch,
		scope.DecisionHeadDigest, scope.EventDigest, scope.AudienceDigest})
	if err != nil || scope.DecisionEpoch < 1 || scope.DecisionEpoch > 17 ||
		scope.RequesterProfileID == scope.RecipientProfileID ||
		friendEventFenceHash("pawtalk-friends-preaccept-event-fence-scope-v1\x00", scopeJSON) != evidence.RequesterCommitment.ScopeDigest {
		return denied, errFriendEventFenceEvidence
	}
	for _, value := range []string{scope.RelayID, scope.GenerationID, scope.RequesterProfileID,
		scope.RequesterDeviceID, scope.RecipientProfileID, scope.RequestID, scope.RequestDigest,
		scope.DecisionHeadDigest, scope.EventDigest, scope.AudienceDigest} {
		if !validHexID(value, 64) {
			return denied, errFriendEventFenceEvidence
		}
	}
	commitment := evidence.RequesterCommitment
	if commitment.Version != 1 || commitment.EventDigest != scope.EventDigest ||
		commitment.AudienceDigest != scope.AudienceDigest ||
		commitment.DecisionHeadDigest != scope.DecisionHeadDigest ||
		commitment.RequesterDeviceID != scope.RequesterDeviceID ||
		commitment.IssuedAtMS <= 0 || commitment.IssuedAtMS > now.UnixMilli() ||
		commitment.ExpiresAtMS <= commitment.IssuedAtMS ||
		(phase != "CLOSED" && commitment.ExpiresAtMS <= now.UnixMilli()) {
		return denied, errFriendEventFenceEvidence
	}
	requesterKey, err := friendEventFencePublicKey(trustedRequesterKey, scope.RequesterDeviceID)
	if err != nil {
		return denied, errFriendEventFenceEvidence
	}
	frame, err := signatureFrame("pawtalk-friends-preaccept-event-fence-requester-v1", "1",
		commitment.ScopeDigest, commitment.EventDigest, commitment.AudienceDigest,
		commitment.DecisionHeadDigest, commitment.RequesterDeviceID,
		strconv.FormatInt(commitment.IssuedAtMS, 10), strconv.FormatInt(commitment.ExpiresAtMS, 10))
	if err != nil || !friendEventFenceVerifySignature(requesterKey, frame, commitment.Signature) {
		return denied, errFriendEventFenceEvidence
	}
	receipts := make([]friendEventFenceReceipt, 0, len(ids))
	eventIDs, receiptIDs := map[string]bool{}, map[string]bool{}
	for _, holder := range evidence.Holders {
		if holder.Receipt == nil {
			continue
		}
		receipt := *holder.Receipt
		if receipt.Version != 1 || receipt.ScopeDigest != commitment.ScopeDigest ||
			receipt.RecipientDeviceID != holder.DeviceID || !validHexID(receipt.EventID, 64) ||
			!validHexID(receipt.ReceiptID, 64) || receipt.EventID == receipt.ReceiptID ||
			eventIDs[receipt.EventID] || receiptIDs[receipt.ReceiptID] ||
			receipt.IssuedAtMS < commitment.IssuedAtMS || receipt.IssuedAtMS > now.UnixMilli() ||
			receipt.ExpiresAtMS > commitment.ExpiresAtMS ||
			(phase != "CLOSED" && receipt.ExpiresAtMS <= now.UnixMilli()) ||
			receipt.ExpiresAtMS <= receipt.IssuedAtMS {
			return denied, errFriendEventFenceEvidence
		}
		key, _ := friendEventFencePublicKey(holder.DeviceKey, holder.DeviceID)
		frame, err := signatureFrame("pawtalk-friends-preaccept-event-fence-receipt-v1",
			receipt.ScopeDigest, receipt.RecipientDeviceID, receipt.EventID, receipt.ReceiptID,
			strconv.FormatInt(receipt.IssuedAtMS, 10), strconv.FormatInt(receipt.ExpiresAtMS, 10))
		if err != nil || !friendEventFenceVerifySignature(key, frame, receipt.Signature) {
			return denied, errFriendEventFenceEvidence
		}
		eventIDs[receipt.EventID], receiptIDs[receipt.ReceiptID] = true, true
		receipts = append(receipts, receipt)
	}
	if phase == "COMPLETE" && len(receipts) != len(ids) {
		return denied, errFriendEventFenceEvidence
	}
	receiptsJSON, err := json.Marshal(receipts)
	if err != nil {
		return denied, errFriendEventFenceEvidence
	}
	return friendEventFenceInspection{ReceiptsRoot: friendEventFenceHash(friendEventFencePartialDomain, receiptsJSON),
		ReceiptCount: len(receipts), Complete: len(receipts) == len(ids)}, nil
}

func friendEventFenceHash(domain string, value []byte) string {
	sum := sha256.Sum256(append([]byte(domain), value...))
	return hex.EncodeToString(sum[:])
}

func friendEventFencePublicKey(encoded, deviceID string) (ed25519.PublicKey, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize ||
		base64.RawURLEncoding.EncodeToString(key) != encoded || publicKeyID(key) != deviceID {
		return nil, errFriendEventFenceEvidence
	}
	return ed25519.PublicKey(key), nil
}

func friendEventFenceVerifySignature(key ed25519.PublicKey, frame []byte, encoded string) bool {
	signature, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(signature) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(signature) == encoded && ed25519.Verify(key, frame, signature)
}
