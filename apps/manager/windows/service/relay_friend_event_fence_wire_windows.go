//go:build windows

package main

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

var errWindowsFriendEventFence = errors.New("friend event fence Host evidence is unavailable")

const windowsFriendEventFenceDomain = "pawtalk-relay-friend-event-fence-host-read-"

type windowsFriendEventFenceFrame struct {
	Version                   int                             `json:"version"`
	Binding                   windowsRelayWorkerBinding       `json:"binding"`
	Scope                     windowsCommunityDisclosureScope `json:"scope"`
	Head                      windowsRelayAuthorityHead       `json:"head"`
	Lineage                   windowsFriendDecisionLineage    `json:"lineage"`
	RequesterID               string                          `json:"requesterId"`
	RequestID                 string                          `json:"requestId"`
	EventDigest               string                          `json:"eventDigest"`
	Nonce                     string                          `json:"nonce"`
	Challenge                 string                          `json:"challenge,omitempty"`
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

func (frame windowsFriendEventFenceFrame) validBase() bool {
	return frame.Version == 1 && windowsRelayFloorProject.MatchString(frame.Binding.Project) &&
		windowsRelayLaunchHex(frame.Binding.RelayID, 64) &&
		windowsRelayLaunchHex(frame.Binding.Generation, 64) &&
		windowsRelayLaunchHex(frame.Binding.RuntimeID, 32) &&
		frame.Scope.Project == frame.Binding.Project &&
		frame.Scope.RelayID == frame.Binding.RelayID &&
		frame.Scope.GenerationID == frame.Binding.Generation &&
		windowsRelayLaunchHex(frame.Scope.ServerID, 32) &&
		windowsRelayLaunchHex(frame.Scope.CutoverDigest, 64) &&
		frame.Head.valid() && frame.Lineage.valid(frame.Head) &&
		windowsRelayLaunchHex(frame.RequesterID, 64) &&
		windowsRelayLaunchHex(frame.RequestID, 64) &&
		windowsRelayLaunchHex(frame.EventDigest, 64) &&
		windowsRelayLaunchHex(frame.Nonce, 64) &&
		frame.IssuedAtMS > 0 && frame.ExpiresAtMS <= 1<<53-1 &&
		frame.ExpiresAtMS > frame.IssuedAtMS &&
		frame.ExpiresAtMS-frame.IssuedAtMS <= 5000
}

func (frame windowsFriendEventFenceFrame) fields(response bool) ([]string, error) {
	if !frame.validBase() {
		return nil, errWindowsFriendEventFence
	}
	fields := []string{frame.Binding.Project, frame.Binding.RelayID, frame.Binding.Generation,
		frame.Binding.RuntimeID, frame.Scope.Project, frame.Scope.ServerID,
		frame.Scope.CutoverDigest, frame.Scope.RelayID, frame.Scope.GenerationID,
		strconv.FormatUint(frame.Head.Revision, 10), frame.Head.Operation, frame.Head.Digest}
	fields = append(fields, frame.Lineage.fields()...)
	fields = append(fields, frame.RequesterID, frame.RequestID, frame.EventDigest,
		frame.Nonce, strconv.FormatInt(frame.IssuedAtMS, 10),
		strconv.FormatInt(frame.ExpiresAtMS, 10))
	if response {
		if !windowsRelayLaunchHex(frame.DecisionHeadDigest, 64) ||
			!windowsRelayLaunchHex(frame.CurrentDecisionHeadDigest, 64) ||
			!windowsRelayLaunchHex(frame.AudienceDigest, 64) ||
			!windowsRelayLaunchHex(frame.ReceiptsRoot, 64) ||
			!windowsRelayLaunchHex(frame.EvidenceDigest, 64) ||
			(frame.Phase != "PENDING" && frame.Phase != "COMPLETE" && frame.Phase != "CLOSED") ||
			frame.ReceiptCount == nil || *frame.ReceiptCount < 0 || *frame.ReceiptCount > 17 ||
			frame.Phase == "COMPLETE" && *frame.ReceiptCount == 0 {
			return nil, errWindowsFriendEventFence
		}
		fields = append(fields, frame.DecisionHeadDigest, frame.CurrentDecisionHeadDigest,
			frame.AudienceDigest, frame.Phase, strconv.Itoa(*frame.ReceiptCount),
			frame.ReceiptsRoot, frame.EvidenceDigest)
	}
	return fields, nil
}

func makeWindowsFriendEventFenceRequest(frame windowsFriendEventFenceFrame,
	secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || frame.Key != "" || frame.MAC != "" ||
		frame.Challenge != "" ||
		frame.Phase != "" || frame.ReceiptCount != nil || frame.EvidenceDigest != "" ||
		frame.DecisionHeadDigest != "" || frame.CurrentDecisionHeadDigest != "" ||
		frame.AudienceDigest != "" || frame.ReceiptsRoot != "" {
		return nil, errWindowsFriendEventFence
	}
	fields, err := frame.fields(false)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	frame.Key = hex.EncodeToString(secret[:])
	proof, err := windowsRelayHostFrameMAC(secret, windowsFriendEventFenceDomain+"request-v1", fields)
	if err != nil {
		return nil, errWindowsFriendEventFence
	}
	frame.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(frame)
	if err != nil || len(raw)+1 > windowsRelayV2BudgetFrameLimit {
		return nil, errWindowsFriendEventFence
	}
	return append(raw, '\n'), nil
}

func verifyWindowsFriendEventFenceResponse(request, response []byte, secret [32]byte,
	nowMS int64, consumeNonce func(string) bool) (windowsFriendEventFenceFrame, error) {
	var denied windowsFriendEventFenceFrame
	if secret == [32]byte{} || len(request) < 2 || len(response) < 2 ||
		len(request) > windowsRelayV2BudgetFrameLimit ||
		len(response) > windowsRelayV2BudgetFrameLimit ||
		request[len(request)-1] != '\n' || response[len(response)-1] != '\n' ||
		rejectDuplicateJSON(request[:len(request)-1]) != nil ||
		rejectDuplicateJSON(response[:len(response)-1]) != nil ||
		!windowsRelayMigrationExactObject(request[:len(request)-1], "version", "binding", "scope", "head", "lineage",
			"requesterId", "requestId", "eventDigest", "nonce", "key", "issuedAtMs", "expiresAtMs", "mac") ||
		!windowsRelayMigrationExactObject(response[:len(response)-1], "version", "binding", "scope", "head", "lineage",
			"requesterId", "requestId", "eventDigest", "nonce", "issuedAtMs", "expiresAtMs",
			"decisionHeadDigest", "currentDecisionHeadDigest", "audienceDigest", "phase",
			"receiptCount", "receiptsRoot", "evidenceDigest", "mac") {
		return denied, errWindowsFriendEventFence
	}
	for _, raw := range [][]byte{request[:len(request)-1], response[:len(response)-1]} {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil ||
			!windowsRelayMigrationExactObject(nested["binding"], "project", "relayId", "generation", "runtimeId") ||
			!windowsRelayMigrationExactObject(nested["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId") ||
			!windowsRelayMigrationExactObject(nested["head"], "revision", "operation", "digest") ||
			!windowsRelayMigrationExactObject(nested["lineage"], "predecessorHead", "transitionHead", "approvalDigest") {
			return denied, errWindowsFriendEventFence
		}
		var lineage map[string]json.RawMessage
		if json.Unmarshal(nested["lineage"], &lineage) != nil ||
			!windowsRelayMigrationExactObject(lineage["predecessorHead"], "revision", "operation", "digest") ||
			!windowsRelayMigrationExactObject(lineage["transitionHead"], "revision", "operation", "digest") {
			return denied, errWindowsFriendEventFence
		}
	}
	var sent, received windowsFriendEventFenceFrame
	if json.Unmarshal(request, &sent) != nil || json.Unmarshal(response, &received) != nil ||
		sent.Key != hex.EncodeToString(secret[:]) || received.Key != "" ||
		!sent.validBase() || !received.validBase() ||
		!windowsRelayLaunchHex(sent.MAC, 64) || !windowsRelayLaunchHex(received.MAC, 64) ||
		nowMS < sent.IssuedAtMS || nowMS >= sent.ExpiresAtMS ||
		received.Binding != sent.Binding || received.Scope != sent.Scope ||
		received.Head != sent.Head || received.Lineage != sent.Lineage ||
		received.RequesterID != sent.RequesterID || received.RequestID != sent.RequestID ||
		received.EventDigest != sent.EventDigest || received.Nonce != sent.Nonce ||
		received.IssuedAtMS != sent.IssuedAtMS || received.ExpiresAtMS != sent.ExpiresAtMS ||
		received.Phase != "COMPLETE" || consumeNonce == nil {
		return denied, errWindowsFriendEventFence
	}
	for _, check := range []struct {
		frame    windowsFriendEventFenceFrame
		domain   string
		response bool
	}{{sent, windowsFriendEventFenceDomain + "request-v1", false},
		{received, windowsFriendEventFenceDomain + "response-v1", true}} {
		fields, err := check.frame.fields(check.response)
		if err != nil {
			return denied, errWindowsFriendEventFence
		}
		proof, err := windowsRelayHostFrameMAC(secret, check.domain, fields)
		given, decodeErr := hex.DecodeString(check.frame.MAC)
		if err != nil || decodeErr != nil || !hmac.Equal(proof, given) {
			return denied, errWindowsFriendEventFence
		}
	}
	if !consumeNonce(sent.Nonce) {
		return denied, errWindowsFriendEventFence
	}
	return received, nil
}
