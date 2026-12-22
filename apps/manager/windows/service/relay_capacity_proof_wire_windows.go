//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityProofWire = errors.New("Windows Relay capacity proof exchange is unavailable")

const windowsRelayCapacityProofRequestDomain = "pawtalk/relay-capacity/windows-proof-request/v1"
const windowsRelayCapacityProofResponseDomain = "pawtalk/relay-capacity/windows-proof-response/v1"
const windowsRelayCapacityProofDigestDomain = "pawtalk/relay-capacity/windows-proof-content/v1"

type windowsRelayCapacityProofRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	MAC               string `json:"mac"`
}

func windowsRelayCapacityProofRequestFields(value windowsRelayCapacityProofRequest) []string {
	return []string{value.Operation, value.Nonce, value.ObservationNonce, value.RuntimeInstanceID,
		value.CommandRevision, value.CommandDigest, value.OperationID}
}

type windowsRelayCapacityProofResponse struct {
	Operation         string          `json:"operation"`
	Nonce             string          `json:"nonce"`
	ObservationNonce  string          `json:"observationNonce"`
	RuntimeInstanceID string          `json:"runtimeInstanceID"`
	CommandDigest     string          `json:"commandDigest"`
	ProofDigest       string          `json:"proofDigest"`
	Proof             json.RawMessage `json:"proof"`
	MAC               string          `json:"mac"`
}

func windowsRelayCapacityProofResponseFields(value windowsRelayCapacityProofResponse) []string {
	return []string{value.Operation, value.Nonce, value.ObservationNonce, value.RuntimeInstanceID,
		value.CommandDigest, value.ProofDigest}
}

// The observation nonce is consumed before reading Host state. A failed proof
// cannot be retried with the same signed Server snapshot; the Server must
// obtain a new one-use challenge and read its F/S/C again.
func handleWindowsRelayNativeProof(ctx context.Context, session *windowsRelayCommunityAuthoritySession,
	raw []byte, live func() bool, root string, owner *windows.SID, artifactSHA string,
	active ...*windowsRelayPinnedCommunitySession) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || session == nil || live == nil || !live() ||
		owner == nil || !owner.IsValid() || len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	var request windowsRelayCapacityProofRequest
	if json.Unmarshal(raw, &request) != nil || request.Operation != "capacity-proof" ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.ObservationNonce, false) ||
		!windowsRelayCapacityRecordHex(request.CommandDigest, false) ||
		!windowsRelayCapacityRecordHex(request.OperationID, false) ||
		!windowsRelayCapacityRecordHex(request.MAC, false) {
		return nil, errWindowsRelayCapacityProofWire
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(canonical, raw) {
		return nil, errWindowsRelayCapacityProofWire
	}
	session.mu.Lock()
	issued, native, runtime, binding, secret := session.issued, session.genesis == "", session.runtimeID, session.binding, session.secret
	session.mu.Unlock()
	if !issued || !native || secret == [32]byte{} || request.RuntimeInstanceID != runtime {
		return nil, errWindowsRelayCapacityProofWire
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityProofRequestDomain,
		windowsRelayCapacityProofRequestFields(request))
	claimed, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, claimed) {
		return nil, errWindowsRelayCapacityProofWire
	}
	session.mu.Lock()
	seenAt, sequence := session.capacitySeenAt, session.capacitySequence
	fresh := session.issued && session.genesis == "" && session.runtimeID == runtime &&
		session.binding == binding && session.secret == secret && session.capacityNonce == "" &&
		session.capacityObservedNonce == request.ObservationNonce && sequence != 0 &&
		time.Since(seenAt) >= 0 && time.Since(seenAt) <= 5*time.Second
	var observed []byte
	if fresh {
		observed = bytes.Clone(session.capacityObserved)
		// Single use even if subsequent Host verification fails.
		session.capacityObservedNonce = ""
	}
	session.mu.Unlock()
	if !fresh || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, root)
	if err != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	defer lease.close()
	_, _, phase, ok := readWindowsRelayCapacitySchemaScope(root, owner, binding, runtime, artifactSHA)
	if !ok || phase != "SCHEMA_CONFIRMED" {
		if len(active) != 1 || !windowsRelayCapacitySuccessorScopeLocked(lease, root, owner,
			binding, runtime, artifactSHA, active[0], session) {
			if len(active) != 1 || !windowsRelayCapacityLiveRefreshPollScopeLocked(lease, root,
				owner, binding, runtime, artifactSHA, active[0], session) {
				return nil, errWindowsRelayCapacityProofWire
			}
		}
	}
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, owner)
	if err != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, owner)
	if err != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	defer clear(policy.key[:])
	commands, err := openWindowsRelayCapacityCommandJournal(control, identity, owner)
	if err != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	defer clear(commands.key[:])
	dir, err := openWindowsRelayFloorDirectoryReadOnly(control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	defer dir.close()
	floor, err := dir.readHostVerifiedSnapshot(root)
	if err != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	now := time.Now().UnixMilli()
	if now <= 0 {
		return nil, errWindowsRelayCapacityProofWire
	}
	proof, err := windowsRelayCapacityProofLocked(lease, floor, identity, policy, commands,
		binding, runtime, observed, request.Nonce, uint64(now))
	if err != nil || proof["commandDigest"] != request.CommandDigest ||
		proof["commandRevision"] != request.CommandRevision || proof["operationID"] != request.OperationID {
		return nil, errWindowsRelayCapacityProofWire
	}
	session.mu.Lock()
	stillCurrent := session.issued && session.genesis == "" && session.runtimeID == runtime &&
		session.binding == binding && session.secret == secret && session.capacitySequence == sequence &&
		session.capacityObservedNonce == "" && bytes.Equal(session.capacityObserved, observed)
	session.mu.Unlock()
	if !stillCurrent || !live() || ctx.Err() != nil || time.Since(seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacityProofWire
	}
	proofRaw, err := json.Marshal(proof)
	if err != nil || len(proofRaw) > windowsRelayCapacityProofLimit {
		return nil, errWindowsRelayCapacityProofWire
	}
	response := windowsRelayCapacityProofResponse{Operation: "capacity-proof-result", Nonce: request.Nonce,
		ObservationNonce: request.ObservationNonce, RuntimeInstanceID: runtime,
		CommandDigest: request.CommandDigest,
		ProofDigest:   windowsRelayCapacityRecordDigest(windowsRelayCapacityProofDigestDomain, proofRaw),
		Proof:         proofRaw}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityProofResponseDomain,
		windowsRelayCapacityProofResponseFields(response))
	if err != nil {
		return nil, errWindowsRelayCapacityProofWire
	}
	response.MAC = hex.EncodeToString(mac)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > windowsRelayFrameLimit {
		return nil, errWindowsRelayCapacityProofWire
	}
	return encoded, nil
}
