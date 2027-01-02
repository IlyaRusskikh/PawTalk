//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

const windowsFriendDecisionHolderLeaseRequestDomain = "pawtalk-relay-friend-decision-holder-lease-request-v1"
const windowsFriendDecisionHolderLeaseResponseDomain = "pawtalk-relay-friend-decision-holder-lease-response-v1"

type windowsFriendDecisionHolderLeaseRequest struct {
	Version             int                             `json:"version"`
	Binding             windowsRelayWorkerBinding       `json:"binding"`
	Scope               windowsCommunityDisclosureScope `json:"scope"`
	Head                windowsRelayAuthorityHead       `json:"head"`
	RequesterID         string                          `json:"requesterId"`
	RequestID           string                          `json:"requestId"`
	FriendRequestDigest string                          `json:"friendRequestDigest"`
	GenesisBytes        string                          `json:"genesisBytes"`
	HolderDeviceID      string                          `json:"holderDeviceId"`
	CapabilityDigest    string                          `json:"capabilityDigest"`
	ClientNonce         string                          `json:"clientNonce"`
	Nonce               string                          `json:"nonce"`
	IssuedAtMS          int64                           `json:"issuedAtMs"`
	ExpiresAtMS         int64                           `json:"expiresAtMs"`
	MAC                 string                          `json:"mac"`
}

func (request windowsFriendDecisionHolderLeaseRequest) fields() []string {
	return []string{request.Binding.Project, request.Binding.RelayID, request.Binding.Generation,
		request.Binding.RuntimeID, request.Scope.ServerID, request.Scope.CutoverDigest,
		strconv.FormatUint(request.Head.Revision, 10), request.Head.Operation, request.Head.Digest,
		request.RequesterID, request.RequestID, request.FriendRequestDigest,
		request.GenesisBytes, request.HolderDeviceID, request.CapabilityDigest,
		request.ClientNonce, request.Nonce, strconv.FormatInt(request.IssuedAtMS, 10),
		strconv.FormatInt(request.ExpiresAtMS, 10)}
}

func parseWindowsFriendDecisionHolderLeaseRequest(raw []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS int64) (windowsFriendDecisionHolderLeaseRequest, error) {
	var denied windowsFriendDecisionHolderLeaseRequest
	if secret == [32]byte{} || len(raw) == 0 || len(raw) > 4096 || rejectDuplicateJSON(raw) != nil {
		return denied, errWindowsFriendDecisionHost
	}
	var request windowsFriendDecisionHolderLeaseRequest
	if json.Unmarshal(raw, &request) != nil || request.Version != 1 || request.Binding != binding ||
		!request.Head.valid() || !windowsRelayFloorProject.MatchString(request.Scope.Project) ||
		request.Scope.Project != binding.Project || request.Scope.RelayID != binding.RelayID ||
		request.Scope.GenerationID != binding.Generation ||
		!windowsRelayLaunchHex(request.Scope.ServerID, 32) ||
		!windowsRelayLaunchHex(request.Scope.CutoverDigest, 64) ||
		!windowsRelayLaunchHex(request.RequesterID, 64) || !windowsRelayLaunchHex(request.RequestID, 64) ||
		!windowsRelayLaunchHex(request.FriendRequestDigest, 64) ||
		!windowsRelayLaunchHex(request.HolderDeviceID, 64) ||
		!windowsRelayLaunchHex(request.CapabilityDigest, 64) ||
		!windowsRelayLaunchHex(request.ClientNonce, 64) || !windowsRelayLaunchHex(request.Nonce, 64) ||
		!windowsRelayLaunchHex(request.MAC, 64) || request.IssuedAtMS < 1 ||
		request.IssuedAtMS > nowMS || nowMS >= request.ExpiresAtMS ||
		request.ExpiresAtMS-request.IssuedAtMS > 5000 || request.ExpiresAtMS > 1<<53-1 {
		return denied, errWindowsFriendDecisionHost
	}
	genesis, err := base64.RawURLEncoding.Strict().DecodeString(request.GenesisBytes)
	if err != nil || len(genesis) < 2 || len(genesis) > 2048 ||
		base64.RawURLEncoding.EncodeToString(genesis) != request.GenesisBytes {
		return denied, errWindowsFriendDecisionHost
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(canonical, raw) {
		return denied, errWindowsFriendDecisionHost
	}
	want, err := windowsRelayHostFrameMAC(secret,
		windowsFriendDecisionHolderLeaseRequestDomain, request.fields())
	actual, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, actual) {
		return denied, errWindowsFriendDecisionHost
	}
	return request, nil
}

func windowsFriendDecisionHolderLeaseResponse(request windowsFriendDecisionHolderLeaseRequest,
	lease windowsFriendDecisionHolderLease, secret [32]byte) ([]byte, error) {
	if secret == [32]byte{} || lease.Scope != request.Scope || lease.Head != request.Head ||
		lease.Decision.RequesterID != request.RequesterID ||
		lease.Decision.RequestID != request.RequestID ||
		lease.Decision.FriendRequestDigest != request.FriendRequestDigest ||
		lease.Holder.DeviceID != request.HolderDeviceID ||
		lease.CapabilityDigest != request.CapabilityDigest ||
		lease.ClientNonce != request.ClientNonce || len(lease.Signature) != 86 {
		return nil, errWindowsFriendDecisionHost
	}
	if _, err := windowsFriendDecisionHolderLeaseFrame(lease); err != nil {
		return nil, err
	}
	proof, err := windowsRelayHostFrameMAC(secret, windowsFriendDecisionHolderLeaseResponseDomain,
		append(request.fields(), lease.Signature))
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Version int                              `json:"version"`
		Nonce   string                           `json:"nonce"`
		Lease   windowsFriendDecisionHolderLease `json:"lease"`
		MAC     string                           `json:"mac"`
	}{1, request.Nonce, lease, hex.EncodeToString(proof)})
}
