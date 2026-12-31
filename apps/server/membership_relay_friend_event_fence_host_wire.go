package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

var errFriendEventFenceHostRead = errors.New("friend event fence Host read unavailable")

const friendEventFenceHostRequestDomain = "pawtalk-relay-friend-event-fence-host-read-request-v1"
const friendEventFenceHostResponseDomain = "pawtalk-relay-friend-event-fence-host-read-response-v1"
const friendEventFenceHostFrameLimit = 8192

type friendEventFenceHostFrame struct {
	Version                   int                             `json:"version"`
	Binding                   relayHostBinding                `json:"binding"`
	Scope                     relayCommunityAuthorityScope    `json:"scope"`
	Head                      relayHostAuthorityHead          `json:"head"`
	Lineage                   *relayFriendDecisionHostLineage `json:"lineage"`
	RequesterID               string                          `json:"requesterId"`
	RequestID                 string                          `json:"requestId"`
	EventDigest               string                          `json:"eventDigest"`
	Nonce                     string                          `json:"nonce"`
	Key                       string                          `json:"key,omitempty"`
	IssuedAtMS                int64                           `json:"issuedAtMs"`
	ExpiresAtMS               int64                           `json:"expiresAtMs"`
	DecisionHeadDigest        string                          `json:"decisionHeadDigest,omitempty"`
	CurrentDecisionHeadDigest string                          `json:"currentDecisionHeadDigest,omitempty"`
	AudienceDigest            string                          `json:"audienceDigest,omitempty"`
	Phase                     string                          `json:"phase,omitempty"`
	ReceiptCount              *int                            `json:"receiptCount,omitempty"`
	ReceiptsRoot              string                          `json:"receiptsRoot,omitempty"`
	EvidenceDigest            string                          `json:"evidenceDigest,omitempty"`
	MAC                       string                          `json:"mac"`
}

func (frame friendEventFenceHostFrame) validBase() bool {
	return frame.Version == 1 && frame.Binding.valid() && frame.Scope.valid() &&
		frame.Scope.Project == frame.Binding.Project &&
		frame.Scope.RelayID == frame.Binding.RelayID &&
		frame.Scope.GenerationID == frame.Binding.Generation &&
		frame.Head.valid() && frame.Lineage.valid(frame.Head) &&
		validHexID(frame.RequesterID, 64) && validHexID(frame.RequestID, 64) &&
		validHexID(frame.EventDigest, 64) && validHexID(frame.Nonce, 64) &&
		frame.IssuedAtMS > 0 && frame.ExpiresAtMS > frame.IssuedAtMS &&
		frame.ExpiresAtMS <= relayHostSafeInteger &&
		frame.ExpiresAtMS-frame.IssuedAtMS <= 5000
}

func (frame friendEventFenceHostFrame) fields(response bool) ([]string, error) {
	if !frame.validBase() {
		return nil, errFriendEventFenceHostRead
	}
	fields := []string{frame.Binding.Project, frame.Binding.RelayID,
		frame.Binding.Generation, frame.Binding.RuntimeID,
		frame.Scope.Project, frame.Scope.ServerID, frame.Scope.CutoverDigest,
		frame.Scope.RelayID, frame.Scope.GenerationID,
		strconv.FormatInt(frame.Head.Revision, 10), frame.Head.Operation, frame.Head.Digest}
	fields = append(fields, frame.Lineage.fields()...)
	fields = append(fields, frame.RequesterID, frame.RequestID, frame.EventDigest,
		frame.Nonce, strconv.FormatInt(frame.IssuedAtMS, 10),
		strconv.FormatInt(frame.ExpiresAtMS, 10))
	if response {
		if !validHexID(frame.DecisionHeadDigest, 64) ||
			!validHexID(frame.CurrentDecisionHeadDigest, 64) ||
			!validHexID(frame.AudienceDigest, 64) || !validHexID(frame.ReceiptsRoot, 64) ||
			!validHexID(frame.EvidenceDigest, 64) || frame.ReceiptCount == nil ||
			*frame.ReceiptCount < 0 || *frame.ReceiptCount > 17 ||
			(frame.Phase != "PENDING" && frame.Phase != "COMPLETE" && frame.Phase != "CLOSED") ||
			(frame.Phase == "COMPLETE" && *frame.ReceiptCount == 0) {
			return nil, errFriendEventFenceHostRead
		}
		fields = append(fields, frame.DecisionHeadDigest, frame.CurrentDecisionHeadDigest,
			frame.AudienceDigest, frame.Phase, strconv.Itoa(*frame.ReceiptCount),
			frame.ReceiptsRoot, frame.EvidenceDigest)
	}
	return fields, nil
}

func (frame friendEventFenceHostFrame) mac(secret [32]byte, response bool) (string, error) {
	fields, err := frame.fields(response)
	if err != nil || secret == [32]byte{} {
		return "", errFriendEventFenceHostRead
	}
	domain := friendEventFenceHostRequestDomain
	if response {
		domain = friendEventFenceHostResponseDomain
	}
	proof, err := relayHostMAC(secret, append([]string{domain}, fields...)...)
	if err != nil {
		return "", errFriendEventFenceHostRead
	}
	return hex.EncodeToString(proof), nil
}

func decodeFriendEventFenceHostRequest(raw []byte, nowMS int64) (friendEventFenceHostFrame, [32]byte, error) {
	var denied friendEventFenceHostFrame
	var secret [32]byte
	if len(raw) < 2 || len(raw) > friendEventFenceHostFrameLimit ||
		!bytes.Equal(bytes.TrimSpace(raw), raw) {
		return denied, secret, errFriendEventFenceHostRead
	}
	object, err := decodeRelayDenyPolicyObject(raw, "version", "binding", "scope", "head", "lineage",
		"requesterId", "requestId", "eventDigest", "nonce", "key", "issuedAtMs", "expiresAtMs", "mac")
	if err != nil {
		return denied, secret, errFriendEventFenceHostRead
	}
	for _, nested := range []struct {
		field string
		names []string
	}{
		{"binding", []string{"project", "relayId", "generation", "runtimeId"}},
		{"scope", []string{"project", "serverId", "cutoverDigest", "relayId", "generationId"}},
		{"head", []string{"revision", "operation", "digest"}},
		{"lineage", []string{"predecessorHead", "transitionHead", "approvalDigest"}},
	} {
		if _, err := decodeRelayDenyPolicyObject(object[nested.field], nested.names...); err != nil {
			return denied, secret, errFriendEventFenceHostRead
		}
	}
	var frame friendEventFenceHostFrame
	if json.Unmarshal(raw, &frame) != nil || !frame.validBase() ||
		!validHexID(frame.Key, 64) || !validHexID(frame.MAC, 64) ||
		frame.DecisionHeadDigest != "" || frame.CurrentDecisionHeadDigest != "" ||
		frame.AudienceDigest != "" || frame.Phase != "" || frame.ReceiptCount != nil ||
		frame.ReceiptsRoot != "" || frame.EvidenceDigest != "" ||
		nowMS < frame.IssuedAtMS || nowMS >= frame.ExpiresAtMS {
		return denied, secret, errFriendEventFenceHostRead
	}
	canonical, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, secret, errFriendEventFenceHostRead
	}
	key, err := hex.DecodeString(frame.Key)
	if err != nil || len(key) != 32 {
		return denied, secret, errFriendEventFenceHostRead
	}
	copy(secret[:], key)
	clear(key)
	want, err := frame.mac(secret, false)
	provided, decodeErr := hex.DecodeString(frame.MAC)
	expected, _ := hex.DecodeString(want)
	if err != nil || decodeErr != nil || !hmac.Equal(provided, expected) {
		clear(secret[:])
		return denied, secret, errFriendEventFenceHostRead
	}
	return frame, secret, nil
}
