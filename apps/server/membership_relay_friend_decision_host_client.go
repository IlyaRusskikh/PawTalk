package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errFriendDecisionHostClient = errors.New("friend decision Host observation unavailable")

const friendDecisionHostRequestDomain = "pawtalk-relay-friend-decision-host-observe-request-v1"
const friendDecisionHostResponseDomain = "pawtalk-relay-friend-decision-host-observe-response-v1"
const friendDecisionHostAttestationDomain = "pawtalk-friend-decision-host-attestation-v1"

func friendDecisionHostVersion(protocol int) (int, string, string, string, string, error) {
	switch protocol {
	case 5:
		return 1, friendDecisionHostRequestDomain, friendDecisionHostResponseDomain,
			friendDecisionHostAttestationDomain, "friend-decision-observe", nil
	case 6:
		return 2, "pawtalk-relay-friend-decision-host-observe-request-v2",
			"pawtalk-relay-friend-decision-host-observe-response-v2",
			"pawtalk-friend-decision-host-attestation-v2", "friend-decision-observe-v6", nil
	case 7:
		return 3, "pawtalk-relay-friend-decision-host-observe-request-v3",
			"pawtalk-relay-friend-decision-host-observe-response-v3",
			"pawtalk-friend-decision-host-attestation-v3", "friend-decision-observe-v7", nil
	case 8:
		return 4, "pawtalk-relay-friend-decision-host-observe-request-v4",
			"pawtalk-relay-friend-decision-host-observe-response-v4",
			"pawtalk-friend-decision-host-attestation-v4", "friend-decision-observe-v8", nil
	default:
		return 0, "", "", "", "", errFriendDecisionHostClient
	}
}

// The retained Host lineage, not a Client-supplied label, binds a historical
// F6 decision head to the stopped F7 transition and the current CLEAN head.
type relayFriendDecisionHostLineage struct {
	PredecessorHead relayHostAuthorityHead `json:"predecessorHead"`
	TransitionHead  relayHostAuthorityHead `json:"transitionHead"`
	ApprovalDigest  string                 `json:"approvalDigest"`
}

func (lineage *relayFriendDecisionHostLineage) valid(current relayHostAuthorityHead) bool {
	return lineage != nil && lineage.PredecessorHead.valid() && lineage.TransitionHead.valid() &&
		validHexID(lineage.ApprovalDigest, 64) &&
		lineage.TransitionHead.Revision == lineage.PredecessorHead.Revision+1 &&
		current.Revision >= lineage.TransitionHead.Revision
}

type relayFriendDecisionHostRequest struct {
	Version             int                             `json:"version"`
	Binding             relayHostBinding                `json:"binding"`
	Scope               relayCommunityAuthorityScope    `json:"scope"`
	Head                relayHostAuthorityHead          `json:"head"`
	Lineage             *relayFriendDecisionHostLineage `json:"lineage,omitempty"`
	RequesterID         string                          `json:"requesterId"`
	RequestID           string                          `json:"requestId"`
	FriendRequestDigest string                          `json:"friendRequestDigest"`
	ClientNonce         string                          `json:"clientNonce"`
	Nonce               string                          `json:"nonce"`
	IssuedAtMS          int64                           `json:"issuedAtMs"`
	ExpiresAtMS         int64                           `json:"expiresAtMs"`
	MAC                 string                          `json:"mac"`
}

type relayFriendDecisionHostAttestation struct {
	Schema      int                             `json:"schema"`
	Scope       relayCommunityAuthorityScope    `json:"scope"`
	Head        relayHostAuthorityHead          `json:"head"`
	Lineage     *relayFriendDecisionHostLineage `json:"lineage,omitempty"`
	Decision    friendDecisionVerifyHead        `json:"decision"`
	ClientNonce string                          `json:"clientNonce"`
	ExpiresAtMS int64                           `json:"expiresAtMs"`
	IssuerKeyID string                          `json:"issuerKeyId"`
	Signature   string                          `json:"signature"`
}

type relayFriendDecisionHostResponse struct {
	Version     int                                `json:"version"`
	Nonce       string                             `json:"nonce"`
	Attestation relayFriendDecisionHostAttestation `json:"attestation"`
	MAC         string                             `json:"mac"`
}

func (request relayFriendDecisionHostRequest) valid() bool {
	lineageValid := request.Lineage == nil && (request.Version == 1 || request.Version == 2) ||
		(request.Version == 3 || request.Version == 4) &&
			(request.Lineage == nil || request.Lineage.valid(request.Head))
	return lineageValid && request.Binding.valid() && request.Scope.valid() && request.Head.valid() &&
		request.Binding.Project == request.Scope.Project && request.Binding.RelayID == request.Scope.RelayID &&
		request.Binding.Generation == request.Scope.GenerationID &&
		validHexID(request.RequesterID, 64) && validHexID(request.RequestID, 64) &&
		validHexID(request.FriendRequestDigest, 64) && validHexID(request.ClientNonce, 64) &&
		validHexID(request.Nonce, 64) && request.IssuedAtMS > 0 &&
		request.ExpiresAtMS > request.IssuedAtMS &&
		request.ExpiresAtMS-request.IssuedAtMS <= relayHostObservationMaxMillis &&
		request.ExpiresAtMS <= relayHostSafeInteger
}

func (request relayFriendDecisionHostRequest) fields() []string {
	fields := []string{request.Binding.Project, request.Binding.RelayID, request.Binding.Generation,
		request.Binding.RuntimeID, request.Scope.ServerID, request.Scope.CutoverDigest,
		strconv.FormatInt(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest}
	if (request.Version == 3 || request.Version == 4) && request.Lineage != nil {
		fields = append(fields, request.Lineage.fields()...)
	}
	return append(fields, request.RequesterID, request.RequestID, request.FriendRequestDigest, request.ClientNonce,
		request.Nonce, strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10))
}

func (lineage relayFriendDecisionHostLineage) fields() []string {
	return []string{strconv.FormatInt(lineage.PredecessorHead.Revision, 10),
		lineage.PredecessorHead.Operation, lineage.PredecessorHead.Digest,
		strconv.FormatInt(lineage.TransitionHead.Revision, 10),
		lineage.TransitionHead.Operation, lineage.TransitionHead.Digest, lineage.ApprovalDigest}
}

func (request relayFriendDecisionHostRequest) mac(secret [32]byte, signature string) ([]byte, error) {
	if secret == [32]byte{} || !request.valid() {
		return nil, errFriendDecisionHostClient
	}
	fields := request.fields()
	_, requestDomain, responseDomain, _, _, err := friendDecisionHostVersion(request.Version + 4)
	if err != nil {
		return nil, err
	}
	if signature == "" {
		return relayHostMAC(secret, append([]string{requestDomain}, fields...)...)
	}
	return relayHostMAC(secret, append([]string{responseDomain}, append(fields, signature)...)...)
}

func (artifact relayFriendDecisionHostAttestation) frame() ([]byte, error) {
	decision := artifact.Decision
	lineageValid := artifact.Lineage == nil && (artifact.Schema == 1 || artifact.Schema == 2) ||
		(artifact.Schema == 3 || artifact.Schema == 4) && artifact.Lineage.valid(artifact.Head)
	if !lineageValid || !artifact.Scope.valid() || !artifact.Head.valid() ||
		!validHexID(artifact.ClientNonce, 64) || !validHexID(artifact.IssuerKeyID, 64) ||
		artifact.ExpiresAtMS < 1 || artifact.ExpiresAtMS > relayHostSafeInteger ||
		!validFriendDecisionSnapshot(relaypolicy.FriendDecisionHead{RequesterID: decision.RequesterID,
			RequestID: decision.RequestID, RequestDigest: decision.FriendRequestDigest,
			RecipientID: decision.RecipientID, CurrentDeviceID: decision.CurrentDeviceID,
			Epoch: decision.Epoch, HeadDigest: decision.HeadDigest, Phase: decision.Phase,
			PendingDigest: decision.PendingDigest, AckDigest: decision.AckDigest,
			ClosedAtMS: decision.ClosedAtMS}) ||
		!validHexID(decision.RequesterID, 64) || !validHexID(decision.RequestID, 64) ||
		!validHexID(decision.FriendRequestDigest, 64) || !validHexID(decision.RecipientID, 64) ||
		!validHexID(decision.CurrentDeviceID, 64) || !validHexID(decision.HeadDigest, 64) {
		return nil, errFriendDecisionHostClient
	}
	_, _, _, domain, _, err := friendDecisionHostVersion(artifact.Schema + 4)
	if err != nil {
		return nil, err
	}
	fields := []string{
		artifact.Scope.Project, artifact.Scope.ServerID, artifact.Scope.CutoverDigest,
		artifact.Scope.RelayID, artifact.Scope.GenerationID, strconv.FormatInt(artifact.Head.Revision, 10),
		artifact.Head.Operation, artifact.Head.Digest}
	if artifact.Schema == 3 || artifact.Schema == 4 {
		fields = append(fields, artifact.Lineage.fields()...)
	}
	fields = append(fields, decision.RequesterID, decision.RequestID,
		decision.FriendRequestDigest, decision.RecipientID, decision.CurrentDeviceID,
		strconv.Itoa(decision.Epoch), decision.HeadDigest, decision.Phase,
		decision.PendingDigest, decision.AckDigest, strconv.FormatInt(decision.ClosedAtMS, 10),
		artifact.ClientNonce, strconv.FormatInt(artifact.ExpiresAtMS, 10), artifact.IssuerKeyID)
	return signatureFrame(append([]string{domain}, fields...)...)
}

func (artifact relayFriendDecisionHostAttestation) verifySignature(public ed25519.PublicKey) bool {
	if len(public) != ed25519.PublicKeySize || artifact.IssuerKeyID != publicKeyID(public) {
		return false
	}
	frame, err := artifact.frame()
	if err != nil {
		return false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(artifact.Signature)
	return err == nil && len(signature) == ed25519.SignatureSize &&
		base64.RawURLEncoding.EncodeToString(signature) == artifact.Signature &&
		ed25519.Verify(public, frame, signature)
}

func (request relayFriendDecisionHostRequest) verifyResponse(secret [32]byte,
	public ed25519.PublicKey, response relayFriendDecisionHostResponse, nowMS int64) bool {
	artifact := response.Attestation
	if !request.valid() || response.Version != request.Version || response.Nonce != request.Nonce ||
		artifact.Schema != request.Version ||
		artifact.Scope != request.Scope || artifact.Head != request.Head ||
		!friendDecisionResponseLineageValid(request, artifact) ||
		artifact.Decision.RequesterID != request.RequesterID ||
		artifact.Decision.RequestID != request.RequestID ||
		artifact.Decision.FriendRequestDigest != request.FriendRequestDigest ||
		artifact.ClientNonce != request.ClientNonce || artifact.ExpiresAtMS != request.ExpiresAtMS ||
		nowMS < request.IssuedAtMS || nowMS >= request.ExpiresAtMS ||
		len(public) != ed25519.PublicKeySize || artifact.IssuerKeyID != publicKeyID(public) ||
		!validHexID(response.MAC, 64) {
		return false
	}
	if !artifact.verifySignature(public) {
		return false
	}
	want, err := request.mac(secret, artifact.Signature)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(response.MAC)
	return err == nil && hmac.Equal(want, got)
}

// For v3/v4 the Host derives lineage from its independently protected F7
// migration marker. The signed response must carry that valid lineage and
// match an exact lineage explicitly supplied by the caller.
func friendDecisionResponseLineageValid(request relayFriendDecisionHostRequest,
	artifact relayFriendDecisionHostAttestation) bool {
	if (request.Version == 3 || request.Version == 4) && request.Lineage == nil {
		return artifact.Lineage.valid(request.Head)
	}
	return friendDecisionLineageEqual(artifact.Lineage, request.Lineage)
}

func friendDecisionLineageEqual(left, right *relayFriendDecisionHostLineage) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func decodeFriendDecisionHostResponse(raw []byte) (relayFriendDecisionHostResponse, error) {
	var denied relayFriendDecisionHostResponse
	if len(raw) == 0 || len(raw) > 4096 {
		return denied, errFriendDecisionHostClient
	}
	outer, err := decodeRelayDenyPolicyObject(raw, "version", "nonce", "attestation", "mac")
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	var version struct {
		Schema int `json:"schema"`
	}
	if json.Unmarshal(outer["attestation"], &version) != nil {
		return denied, errFriendDecisionHostClient
	}
	fields := []string{"schema", "scope", "head", "decision", "clientNonce", "expiresAtMs", "issuerKeyId", "signature"}
	if version.Schema == 3 || version.Schema == 4 {
		fields = append(fields, "lineage")
	} else if version.Schema != 1 && version.Schema != 2 {
		return denied, errFriendDecisionHostClient
	}
	inner, err := decodeRelayDenyPolicyObject(outer["attestation"], fields...)
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	if _, err = decodeRelayDenyPolicyObject(inner["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, errFriendDecisionHostClient
	}
	if _, err = decodeRelayDenyPolicyObject(inner["head"], "revision", "operation", "digest"); err != nil {
		return denied, errFriendDecisionHostClient
	}
	if version.Schema == 3 || version.Schema == 4 {
		lineage, err := decodeRelayDenyPolicyObject(inner["lineage"], "predecessorHead", "transitionHead", "approvalDigest")
		if err != nil {
			return denied, errFriendDecisionHostClient
		}
		for _, key := range []string{"predecessorHead", "transitionHead"} {
			if _, err = decodeRelayDenyPolicyObject(lineage[key], "revision", "operation", "digest"); err != nil {
				return denied, errFriendDecisionHostClient
			}
		}
	}
	if _, err = decodeRelayDenyPolicyObject(inner["decision"], "requesterId", "requestId", "friendRequestDigest",
		"recipientId", "currentDeviceId", "epoch", "headDigest", "phase", "pendingDigest",
		"ackDigest", "closedAtMs"); err != nil {
		return denied, errFriendDecisionHostClient
	}
	if json.Unmarshal(raw, &denied) != nil {
		return relayFriendDecisionHostResponse{}, errFriendDecisionHostClient
	}
	return denied, nil
}

func queryFriendDecisionHostObserve(ctx context.Context, binding relayHostBinding, scope relayCommunityAuthorityScope,
	head relayHostAuthorityHead, requesterID, requestID, requestDigest, clientNonce string,
	secret [32]byte, public ed25519.PublicKey, clock func() time.Time,
	exchange exchangeCommunityDisclosureHost) (relayFriendDecisionHostAttestation, error) {
	return queryFriendDecisionHostObserveProtocol(ctx, binding, scope, head, requesterID, requestID,
		requestDigest, clientNonce, secret, public, clock, exchange, 5)
}

func queryFriendDecisionHostObserveProtocol(ctx context.Context, binding relayHostBinding, scope relayCommunityAuthorityScope,
	head relayHostAuthorityHead, requesterID, requestID, requestDigest, clientNonce string,
	secret [32]byte, public ed25519.PublicKey, clock func() time.Time,
	exchange exchangeCommunityDisclosureHost, protocol int) (relayFriendDecisionHostAttestation, error) {
	var denied relayFriendDecisionHostAttestation
	version, _, _, _, operation, versionErr := friendDecisionHostVersion(protocol)
	if versionErr != nil || ctx == nil || ctx.Err() != nil || clock == nil || exchange == nil || len(public) != ed25519.PublicKeySize {
		return denied, errFriendDecisionHostClient
	}
	issued := clock().UnixMilli()
	if issued < 1 || issued > relayHostSafeInteger-relayHostObservationMaxMillis {
		return denied, errFriendDecisionHostClient
	}
	nonce, err := randomHex(32)
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	request := relayFriendDecisionHostRequest{Version: version, Binding: binding, Scope: scope, Head: head,
		RequesterID: requesterID, RequestID: requestID, FriendRequestDigest: requestDigest,
		ClientNonce: clientNonce, Nonce: nonce, IssuedAtMS: issued,
		ExpiresAtMS: issued + relayHostObservationMaxMillis}
	mac, err := request.mac(secret, "")
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(struct {
		Operation string                         `json:"operation"`
		Request   relayFriendDecisionHostRequest `json:"request"`
	}{Operation: operation, Request: request})
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	callCtx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	reply, err := exchange(callCtx, wire)
	if err != nil || callCtx.Err() != nil {
		return denied, errFriendDecisionHostClient
	}
	response, err := decodeFriendDecisionHostResponse(reply)
	if err != nil || !request.verifyResponse(secret, public, response, clock().UnixMilli()) {
		return denied, errFriendDecisionHostClient
	}
	return response.Attestation, nil
}
