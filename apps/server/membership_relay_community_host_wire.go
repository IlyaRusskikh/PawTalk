package main

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
)

var errCommunityDisclosureHostWire = errors.New("Community disclosure Host request unavailable")

type relayCommunityHostRequest struct {
	Schema        int                          `json:"schema"`
	Action        string                       `json:"action"`
	Scope         relayCommunityAuthorityScope `json:"scope"`
	RuntimeID     string                       `json:"runtimeId"`
	Nonce         string                       `json:"nonce"`
	Head          *relayCommunityAuthorityHead `json:"head,omitempty"`
	Committed     *relayCommunityAuthorityHead `json:"committed,omitempty"`
	Predecessor   *relayCommunityAuthorityHead `json:"predecessor,omitempty"`
	Successor     *relayCommunityAuthorityHead `json:"successor,omitempty"`
	NextSequence  *int64                       `json:"nextSequence,omitempty"`
	OperationID   string                       `json:"operationId,omitempty"`
	RequestDigest string                       `json:"requestDigest,omitempty"`
	ProofNonce    string                       `json:"proofNonce,omitempty"`
	IssuedAtMS    int64                        `json:"issuedAtMs"`
	ExpiresAtMS   int64                        `json:"expiresAtMs"`
	MAC           string                       `json:"mac"`
}

type relayCommunityHostResponse struct {
	Schema int    `json:"schema"`
	Action string `json:"action"`
	Nonce  string `json:"nonce"`
	MAC    string `json:"mac"`
}

func (request relayCommunityHostRequest) valid() bool {
	if request.Schema != 2 || !request.Scope.valid() || !validHexID(request.RuntimeID, 32) ||
		!validHexID(request.Nonce, 64) || request.IssuedAtMS < 1 ||
		request.ExpiresAtMS <= request.IssuedAtMS ||
		request.ExpiresAtMS-request.IssuedAtMS > relayHostObservationMaxMillis ||
		request.ExpiresAtMS > relayHostSafeInteger {
		return false
	}
	switch request.Action {
	case "beginRuntime":
		return request.Head != nil && request.Head.valid() && request.Predecessor == nil &&
			request.Committed == nil && request.Successor == nil && request.NextSequence == nil && request.OperationID == "" &&
			request.RequestDigest == "" && request.ProofNonce == ""
	case "endRuntime":
		return request.Committed != nil && request.Committed.valid() && request.Head == nil &&
			request.Predecessor == nil && request.Successor == nil && request.NextSequence == nil &&
			request.OperationID == "" && request.RequestDigest == "" && request.ProofNonce == ""
	case "observe":
		return request.Head != nil && request.Head.valid() && request.Committed == nil && request.Predecessor == nil &&
			request.Successor == nil && request.NextSequence == nil && request.OperationID == "" &&
			validHexID(request.RequestDigest, 64) && validHexID(request.ProofNonce, 64)
	case "prepare":
		return request.Head == nil && request.Committed == nil && request.Predecessor != nil && request.Predecessor.valid() &&
			request.Successor == nil && request.NextSequence != nil &&
			*request.NextSequence == request.Predecessor.Sequence+1 &&
			*request.NextSequence <= relayHostSafeInteger && validHexID(request.OperationID, 64) &&
			request.OperationID != request.Predecessor.OperationID &&
			request.RequestDigest == "" && request.ProofNonce == ""
	case "finalize":
		return request.Head == nil && request.Committed == nil && request.Predecessor != nil && request.Predecessor.valid() &&
			request.Successor != nil && request.Successor.valid() &&
			request.Successor.Sequence == request.Predecessor.Sequence+1 &&
			request.Successor.OperationID != request.Predecessor.OperationID &&
			request.NextSequence == nil && request.OperationID == "" &&
			request.RequestDigest == "" && request.ProofNonce == ""
	default:
		return false
	}
}

func (request relayCommunityHostRequest) mac(secret [32]byte, response bool) ([]byte, error) {
	if secret == [32]byte{} || !request.valid() {
		return nil, errCommunityDisclosureHostWire
	}
	phase := "request"
	if response {
		phase = "response"
	}
	domain := "pawtalk-community-disclosure-host-" + request.Action + "-" + phase + "-v1"
	fields := []string{domain, request.Action, request.Scope.Project, request.Scope.ServerID,
		request.Scope.CutoverDigest, request.Scope.RelayID, request.Scope.GenerationID,
		request.RuntimeID, request.Nonce}
	appendHead := func(head *relayCommunityAuthorityHead) {
		fields = append(fields, strconv.FormatInt(head.Sequence, 10), head.OperationID, head.AuthorityDigest)
	}
	switch request.Action {
	case "beginRuntime", "observe":
		appendHead(request.Head)
		if request.Action == "observe" {
			fields = append(fields, request.RequestDigest, request.ProofNonce)
		}
	case "endRuntime":
		appendHead(request.Committed)
	case "prepare":
		appendHead(request.Predecessor)
		fields = append(fields, strconv.FormatInt(*request.NextSequence, 10), request.OperationID)
	case "finalize":
		appendHead(request.Predecessor)
		appendHead(request.Successor)
	}
	fields = append(fields, strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
	return relayHostMAC(secret, fields...)
}

func (request relayCommunityHostRequest) signed(secret [32]byte) (relayCommunityHostRequest, error) {
	mac, err := request.mac(secret, false)
	if err != nil {
		return relayCommunityHostRequest{}, err
	}
	request.MAC = hex.EncodeToString(mac)
	return request, nil
}

func (request relayCommunityHostRequest) verifyResponse(secret [32]byte, response relayCommunityHostResponse) bool {
	if response.Schema != 2 || response.Action != request.Action || response.Nonce != request.Nonce ||
		!validHexID(response.MAC, 64) {
		return false
	}
	expected, err := request.mac(secret, true)
	if err != nil {
		return false
	}
	provided, err := hex.DecodeString(response.MAC)
	return err == nil && hmac.Equal(expected, provided)
}

func decodeRelayCommunityHostRequest(raw []byte) (relayCommunityHostRequest, error) {
	var denied relayCommunityHostRequest
	if len(raw) > 4096 {
		return denied, errCommunityDisclosureHostWire
	}
	base := []string{"schema", "action", "scope", "runtimeId", "nonce", "issuedAtMs", "expiresAtMs", "mac"}
	// Decode the action first without trusting struct unmarshalling's duplicate
	// and case-insensitive field handling.
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) != nil || len(probe) < len(base) {
		return denied, errCommunityDisclosureHostWire
	}
	var action string
	if json.Unmarshal(probe["action"], &action) != nil {
		return denied, errCommunityDisclosureHostWire
	}
	fields := append([]string(nil), base...)
	switch action {
	case "beginRuntime":
		fields = append(fields, "head")
	case "endRuntime":
		fields = append(fields, "committed")
	case "observe":
		fields = append(fields, "head", "requestDigest", "proofNonce")
	case "prepare":
		fields = append(fields, "predecessor", "nextSequence", "operationId")
	case "finalize":
		fields = append(fields, "predecessor", "successor")
	default:
		return denied, errCommunityDisclosureHostWire
	}
	object, err := decodeRelayDenyPolicyObject(raw, fields...)
	if err != nil {
		return denied, errCommunityDisclosureHostWire
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "project", "serverId",
		"cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, errCommunityDisclosureHostWire
	}
	for _, key := range []string{"head", "committed", "predecessor", "successor"} {
		if nested := object[key]; nested != nil {
			if _, err := decodeRelayDenyPolicyObject(nested, "sequence", "operationId", "authorityDigest"); err != nil {
				return denied, errCommunityDisclosureHostWire
			}
		}
	}
	if json.Unmarshal(raw, &denied) != nil || !denied.valid() || !validHexID(denied.MAC, 64) {
		return relayCommunityHostRequest{}, errCommunityDisclosureHostWire
	}
	return denied, nil
}

func decodeRelayCommunityHostResponse(raw []byte) (relayCommunityHostResponse, error) {
	var denied relayCommunityHostResponse
	if len(raw) > 512 {
		return denied, errCommunityDisclosureHostWire
	}
	if _, err := decodeRelayDenyPolicyObject(raw, "schema", "action", "nonce", "mac"); err != nil ||
		json.Unmarshal(raw, &denied) != nil || denied.Schema != 2 ||
		!validHexID(denied.Nonce, 64) || !validHexID(denied.MAC, 64) {
		return relayCommunityHostResponse{}, errCommunityDisclosureHostWire
	}
	return denied, nil
}
