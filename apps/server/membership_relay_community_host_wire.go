package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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
	Schema      int                              `json:"schema"`
	Action      string                           `json:"action"`
	Nonce       string                           `json:"nonce"`
	Attestation *relayCommunityClientAttestation `json:"attestation,omitempty"`
	MAC         string                           `json:"mac"`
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
	case "beginMigration":
		return request.Head != nil && request.Head.valid() && request.Predecessor == nil &&
			request.Committed == nil && request.Successor == nil && request.NextSequence == nil &&
			validHexID(request.OperationID, 64) && request.RequestDigest == "" && request.ProofNonce == ""
	case "activate", "beginRuntime":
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
	case "activate", "beginRuntime", "beginMigration", "observe":
		appendHead(request.Head)
		if request.Action == "beginMigration" {
			fields = append(fields, request.OperationID)
		}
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
		response.Attestation != nil || !validHexID(response.MAC, 64) {
		return false
	}
	expected, err := request.mac(secret, true)
	if err != nil {
		return false
	}
	provided, err := hex.DecodeString(response.MAC)
	return err == nil && hmac.Equal(expected, provided)
}

// The signed observe response binds the exact client artifact to the private
// Host channel. Schema 2 observe responses cannot authorize a public proof.
func (request relayCommunityHostRequest) observeResponseMAC(secret [32]byte,
	artifact relayCommunityClientAttestation) ([]byte, error) {
	if request.Action != "observe" || !request.valid() || secret == [32]byte{} {
		return nil, errCommunityDisclosureHostWire
	}
	frame, err := artifact.frame()
	if err != nil {
		return nil, errCommunityDisclosureHostWire
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(artifact.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, errCommunityDisclosureHostWire
	}
	digest := sha256.New()
	_, _ = digest.Write(frame)
	_, _ = digest.Write(signature)
	return request.observeResponseMACWithDigest(secret, hex.EncodeToString(digest.Sum(nil)))
}

func (request relayCommunityHostRequest) observeResponseMACWithDigest(secret [32]byte,
	artifactDigest string) ([]byte, error) {
	if request.Action != "observe" || !request.valid() || secret == [32]byte{} ||
		!validHexID(artifactDigest, 64) {
		return nil, errCommunityDisclosureHostWire
	}
	return relayHostMAC(secret, "pawtalk-community-disclosure-host-observe-response-v2", request.Action,
		request.Scope.Project, request.Scope.ServerID, request.Scope.CutoverDigest,
		request.Scope.RelayID, request.Scope.GenerationID, request.RuntimeID, request.Nonce,
		strconv.FormatInt(request.Head.Sequence, 10), request.Head.OperationID, request.Head.AuthorityDigest,
		request.RequestDigest, request.ProofNonce, strconv.FormatInt(request.IssuedAtMS, 10),
		strconv.FormatInt(request.ExpiresAtMS, 10), artifactDigest)
}

func (request relayCommunityHostRequest) verifyObserveResponse(secret [32]byte,
	public ed25519.PublicKey, response relayCommunityHostResponse, nowMS int64) bool {
	if !request.valid() || request.Action != "observe" || response.Schema != 3 || response.Action != "observe" ||
		response.Nonce != request.Nonce || response.Attestation == nil || !validHexID(response.MAC, 64) ||
		nowMS < request.IssuedAtMS || nowMS >= request.ExpiresAtMS {
		return false
	}
	artifact := *response.Attestation
	if artifact.Scope != request.Scope || artifact.Head != *request.Head ||
		artifact.RequestDigest != request.RequestDigest || artifact.ProofNonce != request.ProofNonce ||
		artifact.ExpiresAtMS <= nowMS || artifact.ExpiresAtMS > request.ExpiresAtMS ||
		!artifact.verifySignature(public) {
		return false
	}
	expected, err := request.observeResponseMAC(secret, artifact)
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
	case "beginMigration":
		fields = append(fields, "head", "operationId")
	case "activate", "beginRuntime":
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
	if len(raw) > 2048 {
		return denied, errCommunityDisclosureHostWire
	}
	var probe struct {
		Schema int `json:"schema"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return denied, errCommunityDisclosureHostWire
	}
	fields := []string{"schema", "action", "nonce", "mac"}
	if probe.Schema == 3 {
		fields = append(fields, "attestation")
	}
	object, err := decodeRelayDenyPolicyObject(raw, fields...)
	if err != nil || (probe.Schema != 2 && probe.Schema != 3) ||
		json.Unmarshal(raw, &denied) != nil ||
		!validHexID(denied.Nonce, 64) || !validHexID(denied.MAC, 64) {
		return relayCommunityHostResponse{}, errCommunityDisclosureHostWire
	}
	if denied.Schema == 2 && denied.Attestation != nil || denied.Schema == 3 &&
		(denied.Action != "observe" || denied.Attestation == nil) {
		return relayCommunityHostResponse{}, errCommunityDisclosureHostWire
	}
	if denied.Schema == 3 {
		artifact, err := decodeRelayDenyPolicyObject(object["attestation"], "schema", "scope", "head",
			"requestDigest", "proofNonce", "expiresAtMs", "issuerKeyId", "signature")
		if err != nil || denied.Attestation.Schema != 1 {
			return relayCommunityHostResponse{}, errCommunityDisclosureHostWire
		}
		if _, err = decodeRelayDenyPolicyObject(artifact["scope"], "project", "serverId", "cutoverDigest",
			"relayId", "generationId"); err != nil {
			return relayCommunityHostResponse{}, errCommunityDisclosureHostWire
		}
		if _, err = decodeRelayDenyPolicyObject(artifact["head"], "sequence", "operationId",
			"authorityDigest"); err != nil {
			return relayCommunityHostResponse{}, errCommunityDisclosureHostWire
		}
	}
	return denied, nil
}
