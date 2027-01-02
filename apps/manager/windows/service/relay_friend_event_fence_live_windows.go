//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
)

const windowsFriendEventFenceLiveDomain = "pawtalk-relay-friend-event-fence-live-"

type windowsFriendEventFenceLiveEnvelope struct {
	Operation string                       `json:"operation"`
	Request   windowsFriendEventFenceFrame `json:"request"`
}

type windowsFriendEventFenceLivePending struct {
	mu        sync.Mutex
	begin     windowsFriendEventFenceFrame
	challenge string
	deadline  int64
	active    bool
}

type windowsFriendEventFenceLiveBeginReceipt struct {
	Version     int    `json:"version"`
	Nonce       string `json:"nonce"`
	Challenge   string `json:"challenge"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
	MAC         string `json:"mac"`
}

type windowsFriendEventFenceLiveFinishReceipt struct {
	Version        int                             `json:"version"`
	Nonce          string                          `json:"nonce"`
	Challenge      string                          `json:"challenge"`
	EvidenceDigest string                          `json:"evidenceDigest"`
	MAC            string                          `json:"mac"`
	Outcome        *windowsFriendEventFenceOutcome `json:"outcome,omitempty"`
}

func decodeWindowsFriendEventFenceLive(raw []byte, operation string,
	requestFields ...string) (windowsFriendEventFenceFrame, error) {
	var denied windowsFriendEventFenceFrame
	if len(raw) < 2 || len(raw) > 4096 || rejectDuplicateJSON(raw) != nil ||
		!windowsRelayMigrationExactObject(raw, "operation", "request") {
		return denied, errWindowsFriendEventFence
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil ||
		!windowsRelayMigrationExactObject(fields["request"], requestFields...) {
		return denied, errWindowsFriendEventFence
	}
	var envelope windowsFriendEventFenceLiveEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Operation != operation {
		return denied, errWindowsFriendEventFence
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsFriendEventFence
	}
	return envelope.Request, nil
}

func windowsFriendEventFenceLiveBegin(raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS int64, challenge string) ([]byte, *windowsFriendEventFenceLivePending, error) {
	request, err := decodeWindowsFriendEventFenceLive(raw, "friend-event-fence-host-read-begin-v7",
		"version", "binding", "scope", "head", "lineage", "requesterId", "requestId",
		"eventDigest", "nonce", "issuedAtMs", "expiresAtMs", "mac")
	if err != nil || secret == [32]byte{} || !request.validBase() || request.Binding != binding ||
		request.Key != "" || request.Challenge != "" || request.Phase != "" ||
		request.ReceiptCount != nil || !windowsRelayLaunchHex(request.MAC, 64) ||
		!windowsRelayLaunchHex(challenge, 64) ||
		nowMS < request.IssuedAtMS || nowMS >= request.ExpiresAtMS {
		return nil, nil, errWindowsFriendEventFence
	}
	fields, err := request.fields(false)
	if err != nil {
		return nil, nil, errWindowsFriendEventFence
	}
	proof, err := windowsRelayHostFrameMAC(secret, windowsFriendEventFenceLiveDomain+"begin-request-v1", fields)
	given, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(proof, given) {
		return nil, nil, errWindowsFriendEventFence
	}
	deadline := min(request.ExpiresAtMS, nowMS+4000)
	if deadline <= nowMS {
		return nil, nil, errWindowsFriendEventFence
	}
	proof, err = windowsRelayHostFrameMAC(secret, windowsFriendEventFenceLiveDomain+"begin-response-v1",
		append(fields, challenge, strconv.FormatInt(deadline, 10)))
	if err != nil {
		return nil, nil, errWindowsFriendEventFence
	}
	receipt := windowsFriendEventFenceLiveBeginReceipt{Version: 1, Nonce: request.Nonce,
		Challenge: challenge, ExpiresAtMS: deadline, MAC: hex.EncodeToString(proof)}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return nil, nil, errWindowsFriendEventFence
	}
	pending := &windowsFriendEventFenceLivePending{begin: request, challenge: challenge,
		deadline: deadline, active: true}
	return encoded, pending, nil
}

func windowsFriendEventFenceLiveFinish(raw []byte, pending *windowsFriendEventFenceLivePending,
	secret [32]byte, nowMS int64) ([]byte, windowsFriendEventFenceFrame, error) {
	var denied windowsFriendEventFenceFrame
	if pending == nil {
		return nil, denied, errWindowsFriendEventFence
	}
	pending.mu.Lock()
	defer pending.mu.Unlock()
	if !pending.active {
		return nil, denied, errWindowsFriendEventFence
	}
	pending.active = false // malformed finish also consumes the challenge
	request, err := decodeWindowsFriendEventFenceLive(raw, "friend-event-fence-host-read-finish-v7",
		"version", "binding", "scope", "head", "lineage", "requesterId", "requestId",
		"eventDigest", "nonce", "challenge", "issuedAtMs", "expiresAtMs",
		"decisionHeadDigest", "currentDecisionHeadDigest", "audienceDigest", "phase",
		"receiptCount", "receiptsRoot", "evidenceDigest", "mac")
	if err != nil || secret == [32]byte{} || !windowsRelayLaunchHex(request.MAC, 64) ||
		request.Key != "" || request.Challenge != pending.challenge ||
		request.Binding != pending.begin.Binding || request.Scope != pending.begin.Scope ||
		request.Head != pending.begin.Head || request.Lineage != pending.begin.Lineage ||
		request.RequesterID != pending.begin.RequesterID || request.RequestID != pending.begin.RequestID ||
		request.EventDigest != pending.begin.EventDigest || request.Nonce != pending.begin.Nonce ||
		request.IssuedAtMS != pending.begin.IssuedAtMS || request.ExpiresAtMS != pending.deadline ||
		request.Phase != "COMPLETE" || nowMS < request.IssuedAtMS || nowMS >= pending.deadline {
		return nil, denied, errWindowsFriendEventFence
	}
	fields, err := request.fields(true)
	if err != nil {
		return nil, denied, errWindowsFriendEventFence
	}
	insert := len(fields) - 7
	fields = append(fields[:insert:insert], append([]string{request.Challenge}, fields[insert:]...)...)
	proof, err := windowsRelayHostFrameMAC(secret, windowsFriendEventFenceLiveDomain+"finish-request-v1", fields)
	given, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(proof, given) {
		return nil, denied, errWindowsFriendEventFence
	}
	proof, err = windowsRelayHostFrameMAC(secret, windowsFriendEventFenceLiveDomain+"finish-response-v1", fields)
	if err != nil {
		return nil, denied, errWindowsFriendEventFence
	}
	receipt := windowsFriendEventFenceLiveFinishReceipt{Version: 1, Nonce: request.Nonce,
		Challenge: request.Challenge, EvidenceDigest: request.EvidenceDigest, MAC: hex.EncodeToString(proof)}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return nil, denied, errWindowsFriendEventFence
	}
	return encoded, request, nil
}
