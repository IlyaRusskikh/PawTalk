//go:build windows

package main

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

const windowsRelayProtectedResetCommitRequestDomain = "pawtalk-relay-host-deny-policy-reset-commit-request-v1"
const windowsRelayProtectedResetCommitResponseDomain = "pawtalk-relay-host-deny-policy-reset-commit-response-v1"
const windowsRelayProtectedResetSeededDomain = "pawtalk-relay-host-deny-policy-reset-seeded-v1"
const windowsRelayProtectedResetFinalDomain = "pawtalk-relay-host-deny-policy-reset-finalize-v1"

type windowsRelayProtectedResetCommitRequest struct {
	windowsRelayWorkerBinding
	Nonce              string                         `json:"nonce"`
	Version            int                            `json:"version"`
	IssuedAtMS         int64                          `json:"issuedAtMs"`
	ExpiresAtMS        int64                          `json:"expiresAtMs"`
	MAC                string                         `json:"mac"`
	PreviousGeneration string                         `json:"previousGeneration"`
	PreviousHead       windowsRelayDenyTransitionHead `json:"previousHead"`
	Head               windowsRelayDenyTransitionHead `json:"head"`
	WorkerNonce        string                         `json:"workerNonce"`
	PolicyDigest       string                         `json:"policyDigest"`
}

type windowsRelayProtectedResetCommitPermit struct {
	fields      []string
	expiresAtMS int64
}

type windowsRelayProtectedResetSeededPermit struct {
	fields      []string
	expiresAtMS int64
}

func verifyWindowsRelayProtectedResetCommitRequest(raw []byte, scope windowsRelayProtectedResetScope,
	secret [32]byte, workerNonce string, now time.Time) (windowsRelayProtectedResetCommitPermit, error) {
	if !scope.valid() || secret == [32]byte{} || !windowsRelayLaunchHex(workerNonce, 64) ||
		len(raw) == 0 || len(raw) >= windowsRelayResetPeerFrameLimit || rejectDuplicateJSON(raw) != nil {
		return windowsRelayProtectedResetCommitPermit{}, errWindowsRelayProtectedReset
	}
	envelope, err := windowsRelayPlanJSONObject(raw)
	if err != nil || len(envelope) != 2 || string(envelope["operation"]) != `"deny-policy-reset-commit"` {
		return windowsRelayProtectedResetCommitPermit{}, errWindowsRelayProtectedReset
	}
	object, err := windowsRelayPlanJSONObject(envelope["request"])
	if err != nil || len(object) != 14 ||
		!windowsRelayResetExactObject(object["previousHead"], "revision", "operation", "digest") ||
		!windowsRelayResetExactObject(object["head"], "revision", "operation", "digest") {
		return windowsRelayProtectedResetCommitPermit{}, errWindowsRelayProtectedReset
	}
	for _, key := range []string{"project", "relayId", "generation", "runtimeId", "nonce", "version",
		"issuedAtMs", "expiresAtMs", "mac", "previousGeneration", "previousHead", "head",
		"workerNonce", "policyDigest"} {
		if object[key] == nil {
			return windowsRelayProtectedResetCommitPermit{}, errWindowsRelayProtectedReset
		}
	}
	var request windowsRelayProtectedResetCommitRequest
	if json.Unmarshal(envelope["request"], &request) != nil ||
		request.windowsRelayWorkerBinding != (windowsRelayWorkerBinding{scope.Project, scope.RelayID,
			scope.Generation, scope.RuntimeID}) || request.Version != 1 ||
		!windowsRelayLaunchHex(request.Nonce, 64) || !windowsRelayLaunchHex(request.MAC, 64) ||
		request.PreviousGeneration != scope.PreviousGeneration || request.PreviousHead != scope.PreviousHead ||
		request.Head != scope.Head || request.WorkerNonce != workerNonce ||
		request.PolicyDigest != scope.PolicyDigest || request.IssuedAtMS <= 0 ||
		request.ExpiresAtMS <= request.IssuedAtMS || request.ExpiresAtMS-request.IssuedAtMS > 5000 ||
		now.UnixMilli() < request.IssuedAtMS || now.UnixMilli() >= request.ExpiresAtMS {
		return windowsRelayProtectedResetCommitPermit{}, errWindowsRelayProtectedReset
	}
	fields := []string{scope.Project, scope.RelayID, scope.Generation, scope.RuntimeID, request.Nonce, "1",
		strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10),
		scope.PolicyDigest, scope.PreviousGeneration}
	fields = append(fields, scope.PreviousHead.fields()...)
	fields = append(fields, scope.Head.fields()...)
	fields = append(fields, workerNonce)
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetCommitRequestDomain, fields)
	actual, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, actual) {
		return windowsRelayProtectedResetCommitPermit{}, errWindowsRelayProtectedReset
	}
	return windowsRelayProtectedResetCommitPermit{fields, request.ExpiresAtMS}, nil
}

func (permit windowsRelayProtectedResetCommitPermit) response(secret [32]byte, domain string,
	now time.Time) ([]byte, error) {
	if secret == [32]byte{} || len(permit.fields) == 0 || now.UnixMilli() >= permit.expiresAtMS ||
		domain != windowsRelayProtectedResetCommitResponseDomain {
		return nil, errWindowsRelayProtectedReset
	}
	mac, err := windowsRelayHostFrameMAC(secret, domain, permit.fields)
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	return json.Marshal(struct {
		Version int    `json:"version"`
		MAC     string `json:"mac"`
	}{1, hex.EncodeToString(mac)})
}

func (permit windowsRelayProtectedResetCommitPermit) verifySeeded(raw []byte, secret [32]byte,
	now time.Time) (windowsRelayProtectedResetSeededPermit, error) {
	if secret == [32]byte{} || len(permit.fields) == 0 || now.UnixMilli() >= permit.expiresAtMS ||
		!windowsRelayResetExactObject(raw, "operation", "mac") {
		return windowsRelayProtectedResetSeededPermit{}, errWindowsRelayProtectedReset
	}
	var receipt struct {
		Operation string `json:"operation"`
		MAC       string `json:"mac"`
	}
	if json.Unmarshal(raw, &receipt) != nil || receipt.Operation != "seeded" ||
		!windowsRelayLaunchHex(receipt.MAC, 64) {
		return windowsRelayProtectedResetSeededPermit{}, errWindowsRelayProtectedReset
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetSeededDomain, permit.fields)
	actual, decodeErr := hex.DecodeString(receipt.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, actual) {
		return windowsRelayProtectedResetSeededPermit{}, errWindowsRelayProtectedReset
	}
	return windowsRelayProtectedResetSeededPermit{permit.fields, permit.expiresAtMS}, nil
}

func (permit windowsRelayProtectedResetSeededPermit) finalResponse(secret [32]byte, now time.Time) ([]byte, error) {
	if secret == [32]byte{} || len(permit.fields) == 0 || now.UnixMilli() >= permit.expiresAtMS {
		return nil, errWindowsRelayProtectedReset
	}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayProtectedResetFinalDomain, permit.fields)
	if err != nil {
		return nil, errWindowsRelayProtectedReset
	}
	return json.Marshal(struct {
		Version int    `json:"version"`
		MAC     string `json:"mac"`
	}{1, hex.EncodeToString(mac)})
}
