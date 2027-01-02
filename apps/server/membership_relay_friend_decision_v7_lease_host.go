package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

const friendDecisionV7LeaseRequestDomain = "pawtalk-relay-friend-decision-holder-lease-request-v1"
const friendDecisionV7LeaseResponseDomain = "pawtalk-relay-friend-decision-holder-lease-response-v1"

type relayFriendDecisionV7LeaseHostRequest struct {
	Version             int                          `json:"version"`
	Binding             relayHostBinding             `json:"binding"`
	Scope               relayCommunityAuthorityScope `json:"scope"`
	Head                relayHostAuthorityHead       `json:"head"`
	RequesterID         string                       `json:"requesterId"`
	RequestID           string                       `json:"requestId"`
	FriendRequestDigest string                       `json:"friendRequestDigest"`
	GenesisBytes        string                       `json:"genesisBytes"`
	HolderDeviceID      string                       `json:"holderDeviceId"`
	CapabilityDigest    string                       `json:"capabilityDigest"`
	ClientNonce         string                       `json:"clientNonce"`
	Nonce               string                       `json:"nonce"`
	IssuedAtMS          int64                        `json:"issuedAtMs"`
	ExpiresAtMS         int64                        `json:"expiresAtMs"`
	MAC                 string                       `json:"mac"`
}

type relayFriendDecisionV7LeaseHostResponse struct {
	Version int                              `json:"version"`
	Nonce   string                           `json:"nonce"`
	Lease   relayFriendDecisionV7HolderLease `json:"lease"`
	MAC     string                           `json:"mac"`
}

func (request relayFriendDecisionV7LeaseHostRequest) valid() bool {
	genesis, err := base64.RawURLEncoding.Strict().DecodeString(request.GenesisBytes)
	return request.Version == 1 && request.Binding.valid() && request.Scope.valid() &&
		request.Head.valid() && request.Binding.Project == request.Scope.Project &&
		request.Binding.RelayID == request.Scope.RelayID &&
		request.Binding.Generation == request.Scope.GenerationID &&
		validHexID(request.RequesterID, 64) && validHexID(request.RequestID, 64) &&
		validHexID(request.FriendRequestDigest, 64) && validHexID(request.HolderDeviceID, 64) &&
		validHexID(request.CapabilityDigest, 64) && validHexID(request.ClientNonce, 64) &&
		validHexID(request.Nonce, 64) && err == nil && len(genesis) >= 2 && len(genesis) <= 2048 &&
		base64.RawURLEncoding.EncodeToString(genesis) == request.GenesisBytes &&
		request.IssuedAtMS > 0 && request.ExpiresAtMS > request.IssuedAtMS &&
		request.ExpiresAtMS-request.IssuedAtMS <= relayHostObservationMaxMillis &&
		request.ExpiresAtMS <= relayHostSafeInteger
}

func (request relayFriendDecisionV7LeaseHostRequest) fields() []string {
	return []string{request.Binding.Project, request.Binding.RelayID,
		request.Binding.Generation, request.Binding.RuntimeID, request.Scope.ServerID,
		request.Scope.CutoverDigest, strconv.FormatInt(request.Head.Revision, 10),
		request.Head.Operation, request.Head.Digest, request.RequesterID, request.RequestID,
		request.FriendRequestDigest, request.GenesisBytes, request.HolderDeviceID,
		request.CapabilityDigest, request.ClientNonce, request.Nonce,
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10)}
}

func (request relayFriendDecisionV7LeaseHostRequest) mac(secret [32]byte, signature string) ([]byte, error) {
	if secret == [32]byte{} || !request.valid() {
		return nil, errFriendDecisionHostClient
	}
	fields := request.fields()
	if signature == "" {
		return relayHostMAC(secret, append([]string{friendDecisionV7LeaseRequestDomain}, fields...)...)
	}
	return relayHostMAC(secret, append([]string{friendDecisionV7LeaseResponseDomain},
		append(fields, signature)...)...)
}

func (request relayFriendDecisionV7LeaseHostRequest) verifyResponse(secret [32]byte,
	public ed25519.PublicKey, response relayFriendDecisionV7LeaseHostResponse, nowMS int64) bool {
	lease := response.Lease
	if !request.valid() || response.Version != 1 || response.Nonce != request.Nonce ||
		lease.Scope != request.Scope || lease.Head != request.Head ||
		lease.Decision.RequesterID != request.RequesterID ||
		lease.Decision.RequestID != request.RequestID ||
		lease.Decision.FriendRequestDigest != request.FriendRequestDigest ||
		lease.Holder.DeviceID != request.HolderDeviceID ||
		lease.CapabilityDigest != request.CapabilityDigest ||
		lease.ClientNonce != request.ClientNonce ||
		nowMS < request.IssuedAtMS || nowMS >= request.ExpiresAtMS ||
		!validHexID(response.MAC, 64) || !lease.verifySignature(public, nowMS) {
		return false
	}
	want, err := request.mac(secret, lease.Signature)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(response.MAC)
	return err == nil && hmac.Equal(want, got)
}

func queryFriendDecisionV7HolderLeaseHost(ctx context.Context, binding relayHostBinding,
	scope relayCommunityAuthorityScope, head relayHostAuthorityHead,
	requesterID, requestID, requestDigest string, genesisRaw json.RawMessage,
	holderDeviceID, bearer, clientNonce string, secret [32]byte,
	public ed25519.PublicKey, clock func() time.Time,
	exchange exchangeCommunityDisclosureHost) (relayFriendDecisionV7HolderLease, error) {
	var denied relayFriendDecisionV7HolderLease
	if ctx == nil || ctx.Err() != nil || clock == nil || exchange == nil || len(public) != ed25519.PublicKeySize ||
		len(genesisRaw) < 2 || len(genesisRaw) > 2048 || !json.Valid(genesisRaw) {
		return denied, errFriendDecisionHostClient
	}
	digest, err := opaqueFriendBearerDigest(bearer)
	if err != nil {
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
	request := relayFriendDecisionV7LeaseHostRequest{Version: 1, Binding: binding, Scope: scope, Head: head,
		RequesterID: requesterID, RequestID: requestID, FriendRequestDigest: requestDigest,
		GenesisBytes: base64.RawURLEncoding.EncodeToString(genesisRaw), HolderDeviceID: holderDeviceID,
		CapabilityDigest: hex.EncodeToString(digest[:]), ClientNonce: clientNonce, Nonce: nonce,
		IssuedAtMS: issued, ExpiresAtMS: issued + relayHostObservationMaxMillis}
	mac, err := request.mac(secret, "")
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(struct {
		Operation string                                `json:"operation"`
		Request   relayFriendDecisionV7LeaseHostRequest `json:"request"`
	}{"friend-decision-holder-lease-v7", request})
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	call, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	reply, err := exchange(call, wire)
	if err != nil || call.Err() != nil || len(reply) < 2 || len(reply) > 4096 {
		return denied, errFriendDecisionHostClient
	}
	if _, err = decodeRelayDenyPolicyObject(reply, "version", "nonce", "lease", "mac"); err != nil {
		return denied, errFriendDecisionHostClient
	}
	var response relayFriendDecisionV7LeaseHostResponse
	if json.Unmarshal(reply, &response) != nil || !request.verifyResponse(secret, public, response, clock().UnixMilli()) {
		return denied, errFriendDecisionHostClient
	}
	return response.Lease, nil
}
