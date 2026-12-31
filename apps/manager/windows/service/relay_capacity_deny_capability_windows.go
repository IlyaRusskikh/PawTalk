//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

const windowsRelayDenyCapabilityRequestDomain = "pawtalk-relay-host-deny-policy-capabilities-request-v1"
const windowsRelayDenyCapabilityResponseDomain = "pawtalk-relay-host-deny-policy-capabilities-response-v1"

type windowsRelayDenyCapabilityRequest struct {
	windowsRelayWorkerBinding
	Nonce       string `json:"nonce"`
	Version     int    `json:"version"`
	IssuedAtMS  int64  `json:"issuedAtMs"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
	MAC         string `json:"mac"`
	Head        struct {
		Revision  uint64 `json:"revision"`
		Operation string `json:"operation"`
		Digest    string `json:"digest"`
	} `json:"head"`
}

type windowsRelayCapacityPolicySnapshot struct {
	seenAt       time.Time
	f            windowsRelaySchemaObservation
	policyDigest string
}

// The legacy Python worker has already checked the Host floor. The resident
// independently authenticates its response before using it as a fresh v3
// witness for an explicit operator action.
func verifyWindowsRelayCapacityLegacyPolicyReply(wire, reply []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS int64) (*windowsRelayCapacityPolicySnapshot, error) {
	request, fields, err := verifyWindowsRelayDenyCapabilityRequest(wire, binding, secret, nowMS)
	if err != nil || rejectDuplicateJSON(reply) != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	object, err := windowsRelayPlanJSONObject(reply)
	if err != nil || !bytes.Equal(object["version"], []byte("1")) ||
		(len(object) != 3 && len(object) != 4) {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	var status, provided string
	if !windowsRelayPlanString(object["status"], &status) ||
		!windowsRelayPlanString(object["mac"], &provided) || !windowsRelayLaunchHex(provided, 64) {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	var proof *windowsRelayCapacityPolicySnapshot
	switch status {
	case "available":
		var digest string
		if len(object) != 4 || !windowsRelayPlanString(object["policyDigest"], &digest) ||
			!windowsRelayLaunchHex(digest, 64) {
			return nil, errWindowsRelayCapacityDenyPolicy
		}
		fields = append(fields, status, digest)
		proof = &windowsRelayCapacityPolicySnapshot{seenAt: time.Now(),
			f: windowsRelaySchemaObservation{revision: strconv.FormatUint(request.Head.Revision, 10),
				operation: request.Head.Operation, digest: request.Head.Digest}, policyDigest: digest}
	case "unavailable":
		if len(object) != 3 {
			return nil, errWindowsRelayCapacityDenyPolicy
		}
		fields = append(fields, status)
	default:
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayDenyCapabilityResponseDomain, fields)
	actual, decodeErr := hex.DecodeString(provided)
	if err != nil || decodeErr != nil || !hmac.Equal(want, actual) {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	return proof, nil
}

func verifyWindowsRelayDenyCapabilityRequest(wire []byte, binding windowsRelayWorkerBinding,
	secret [32]byte, nowMS int64) (windowsRelayDenyCapabilityRequest, []string, error) {
	var denied windowsRelayDenyCapabilityRequest
	if secret == [32]byte{} || len(wire) == 0 || len(wire) > windowsRelayFrameLimit ||
		rejectDuplicateJSON(wire) != nil {
		return denied, nil, errWindowsRelayCapacityDenyPolicy
	}
	envelope, err := windowsRelayPlanJSONObject(wire)
	if err != nil || len(envelope) != 2 || string(envelope["operation"]) != `"deny-policy-capabilities"` {
		return denied, nil, errWindowsRelayCapacityDenyPolicy
	}
	fields, err := windowsRelayPlanJSONObject(envelope["request"])
	if err != nil || len(fields) != 10 {
		return denied, nil, errWindowsRelayCapacityDenyPolicy
	}
	for _, name := range []string{"project", "relayId", "generation", "runtimeId", "nonce", "version",
		"issuedAtMs", "expiresAtMs", "mac", "head"} {
		if len(fields[name]) == 0 {
			return denied, nil, errWindowsRelayCapacityDenyPolicy
		}
	}
	head, err := windowsRelayPlanJSONObject(fields["head"])
	if err != nil || len(head) != 3 || len(head["revision"]) == 0 || len(head["operation"]) == 0 ||
		len(head["digest"]) == 0 || json.Unmarshal(envelope["request"], &denied) != nil ||
		denied.windowsRelayWorkerBinding != binding || denied.Version != 1 ||
		!windowsRelayLaunchHex(denied.Nonce, 64) || !windowsRelayLaunchHex(denied.MAC, 64) ||
		denied.Head.Revision == 0 || denied.Head.Revision > windowsRelayHostMaxSafeInteger ||
		!windowsRelayLaunchHex(denied.Head.Operation, 64) || !windowsRelayLaunchHex(denied.Head.Digest, 64) ||
		denied.IssuedAtMS <= 0 || denied.ExpiresAtMS <= denied.IssuedAtMS ||
		denied.ExpiresAtMS-denied.IssuedAtMS > 5000 || nowMS < denied.IssuedAtMS || nowMS >= denied.ExpiresAtMS {
		return windowsRelayDenyCapabilityRequest{}, nil, errWindowsRelayCapacityDenyPolicy
	}
	proof := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID, denied.Nonce,
		"1", strconv.FormatInt(denied.IssuedAtMS, 10), strconv.FormatInt(denied.ExpiresAtMS, 10),
		strconv.FormatUint(denied.Head.Revision, 10), denied.Head.Operation, denied.Head.Digest}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayDenyCapabilityRequestDomain, proof)
	provided, decodeErr := hex.DecodeString(denied.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, provided) {
		return windowsRelayDenyCapabilityRequest{}, nil, errWindowsRelayCapacityDenyPolicy
	}
	return denied, proof, nil
}

// Read-only v3 bridge for the exact pinned ordinary child. Session lock order
// matches the existing ordinary path: session.mu -> Host operation.lock.
func (session *windowsRelayCommunityAuthoritySession) nativeDenyPolicyCapability(ctx context.Context,
	wire []byte, live func() bool, root string) ([]byte, error) {
	if session != nil {
		session.denyCapabilityStage.Store(1)
	}
	if session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.schemaInFlight {
		return []byte(`{"operation":"capacity-busy"}`), nil
	}
	session.policySnapshot.Store(nil)
	if !session.issued || session.secret == [32]byte{} || !live() {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyCapabilityStage.Store(2)
	now := time.Now().UnixMilli()
	request, fields, err := verifyWindowsRelayDenyCapabilityRequest(wire, session.binding, session.secret, now)
	if err != nil {
		return nil, err
	}
	session.denyCapabilityStage.Store(3)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyCapabilityStage.Store(4)
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	view, err := qualifyWindowsRelayNativeFloorSnapshot(snapshot)
	if err != nil || view.floor.MinimumProtocol < 3 || view.floor.MinimumProtocol > 5 ||
		view.floor.Project != session.binding.Project ||
		view.floor.Authority.RelayID != session.binding.RelayID ||
		view.floor.Authority.Generation != session.binding.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil ||
		view.floor.Authority.Committed.Revision != request.Head.Revision ||
		view.floor.Authority.Committed.Operation != request.Head.Operation ||
		view.floor.Authority.Committed.Digest != request.Head.Digest {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyCapabilityStage.Store(5)
	head := windowsRelaySchemaObservation{revision: strconv.FormatUint(request.Head.Revision, 10),
		operation: request.Head.Operation, digest: request.Head.Digest}
	policyDigest, err := readWindowsRelayCapacityDenyPolicyDigestHeld(lease,
		session.binding.Project, session.binding.RelayID, session.binding.Generation, head)
	if err != nil || ctx.Err() != nil || !live() || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.denyCapabilityStage.Store(6)
	fields = append(fields, "available", policyDigest)
	mac, err := windowsRelayHostFrameMAC(session.secret, windowsRelayDenyCapabilityResponseDomain, fields)
	if err != nil || ctx.Err() != nil || !live() || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsRelayCapacityDenyPolicy
	}
	session.policySnapshot.Store(&windowsRelayCapacityPolicySnapshot{seenAt: time.Now(),
		f: head, policyDigest: policyDigest})
	session.denyCapabilityStage.Store(7)
	return json.Marshal(struct {
		Version      int    `json:"version"`
		Status       string `json:"status"`
		PolicyDigest string `json:"policyDigest"`
		MAC          string `json:"mac"`
	}{1, "available", policyDigest, hex.EncodeToString(mac)})
}

func windowsRelayIsDenyCapability(wire []byte) bool {
	return bytes.Contains(wire, []byte(`"deny-policy-capabilities"`))
}
