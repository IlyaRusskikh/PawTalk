//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityIntakePause = errors.New("Windows Relay exact intake pause is unavailable")

const windowsRelayCapacityIntakePauseRequestDomain = "pawtalk/relay-capacity/windows-intake-pause-request/v1"
const windowsRelayCapacityIntakePauseResponseDomain = "pawtalk/relay-capacity/windows-intake-pause-response/v1"

type windowsRelayCapacityIntakePauseRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	MAC               string `json:"mac"`
}

func windowsRelayCapacityIntakePauseRequestFields(v windowsRelayCapacityIntakePauseRequest) []string {
	return []string{v.Operation, v.Nonce, v.ObservationNonce, v.RuntimeInstanceID, v.CommandRevision, v.CommandDigest, v.OperationID}
}

type windowsRelayCapacityIntakePauseResponse struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandDigest     string `json:"commandDigest"`
	FDigest           string `json:"fDigest"`
	SDigest           string `json:"sDigest"`
	CDigest           string `json:"cDigest"`
	PolicyDigest      string `json:"policyDigest"`
	PausedIngress     string `json:"pausedIngress"`
	MAC               string `json:"mac"`
}

func windowsRelayCapacityIntakePauseResponseFields(v windowsRelayCapacityIntakePauseResponse) []string {
	return []string{v.Operation, v.Nonce, v.ObservationNonce, v.RuntimeInstanceID, v.CommandDigest,
		v.FDigest, v.SDigest, v.CDigest, v.PolicyDigest, v.PausedIngress}
}

// Host independently observes the exact active owner's intake status. The
// protected proof is re-evaluated after that potentially blocking query.
func (owner *windowsRelayResidentOwner) handleWindowsRelayNativeIntakePause(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool,
	hostOwner *windows.SID, artifactSHA string) ([]byte, error) {
	if owner == nil || active == nil || active.host == nil || active.session == nil || active.process == nil ||
		ctx == nil || ctx.Err() != nil || live == nil || !live() || hostOwner == nil ||
		len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	var request windowsRelayCapacityIntakePauseRequest
	if json.Unmarshal(raw, &request) != nil || request.Operation != "capacity-intake-pause" ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.ObservationNonce, false) ||
		!windowsRelayCapacityRecordHex(request.CommandDigest, false) ||
		!windowsRelayCapacityRecordHex(request.OperationID, false) ||
		!windowsRelayCapacityRecordHex(request.MAC, false) {
		return nil, errWindowsRelayCapacityIntakePause
	}
	canonical, _ := json.Marshal(request)
	if !bytes.Equal(raw, canonical) {
		return nil, errWindowsRelayCapacityIntakePause
	}
	session := active.session
	session.mu.Lock()
	runtime, binding, secret := session.runtimeID, session.binding, session.secret
	issued := session.issued && session.genesis == "" && session.capacityNonce == "" &&
		session.capacityObservedNonce == request.ObservationNonce
	observed := bytes.Clone(session.capacityObserved)
	sequence, seenAt := session.capacitySequence, session.capacitySeenAt
	session.mu.Unlock()
	defer clear(secret[:])
	if !issued || runtime != request.RuntimeInstanceID || secret == [32]byte{} ||
		owner.communityCurrent.Load() != active || !active.live() || !active.host.matchesPinnedProcess() ||
		time.Since(seenAt) < 0 || time.Since(seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacityIntakePause
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityIntakePauseRequestDomain,
		windowsRelayCapacityIntakePauseRequestFields(request))
	claimed, decodeErr := hex.DecodeString(request.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, claimed) {
		return nil, errWindowsRelayCapacityIntakePause
	}
	// The existing proof route consumes this signed observation nonce and
	// validates the exact current OPEN command, F lineage, policy and budgets.
	proofRequest := windowsRelayCapacityProofRequest{Operation: "capacity-proof",
		Nonce: request.Nonce, ObservationNonce: request.ObservationNonce,
		RuntimeInstanceID: runtime, CommandRevision: request.CommandRevision,
		CommandDigest: request.CommandDigest, OperationID: request.OperationID}
	proofMAC, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityProofRequestDomain,
		windowsRelayCapacityProofRequestFields(proofRequest))
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	proofRequest.MAC = hex.EncodeToString(proofMAC)
	proofWire, _ := json.Marshal(proofRequest)
	proofReply, err := handleWindowsRelayNativeProof(ctx, session, proofWire, live, owner.root, hostOwner, artifactSHA)
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	var wrapped windowsRelayCapacityProofResponse
	var proof map[string]any
	if json.Unmarshal(proofReply, &wrapped) != nil || json.Unmarshal(wrapped.Proof, &proof) != nil ||
		windowsRelayCapacityRecordString(proof, "commandDigest") != request.CommandDigest {
		return nil, errWindowsRelayCapacityIntakePause
	}
	var snapshot struct {
		F struct {
			Revision  string `json:"revision"`
			Operation string `json:"operation"`
			Digest    string `json:"digest"`
		} `json:"f"`
		S struct {
			Digest string `json:"capacityHeadDigest"`
		} `json:"s"`
		C struct {
			Digest string `json:"commandDigest"`
		} `json:"c"`
	}
	if json.Unmarshal(observed, &snapshot) != nil || !windowsRelayCapacityRecordHex(snapshot.F.Digest, false) ||
		!windowsRelayCapacityRecordHex(snapshot.S.Digest, false) ||
		!windowsRelayCapacityRecordHex(snapshot.C.Digest, false) {
		return nil, errWindowsRelayCapacityIntakePause
	}
	var operation [32]byte
	if _, err = rand.Read(operation[:]); err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	statusCommand := windowsRelayIntakeCommand{Action: "status", RuntimeID: binding.RuntimeID,
		Head:      windowsRelayAuthorityHead{Digest: snapshot.F.Digest, Operation: snapshot.F.Operation},
		Operation: hex.EncodeToString(operation[:])}
	revision, valid := windowsRelayCapacityRecordDecimal(snapshot.F.Revision, true)
	if !valid {
		return nil, errWindowsRelayCapacityIntakePause
	}
	statusCommand.Head.Revision = revision
	statusRaw, _ := json.Marshal(statusCommand)
	statusReply := controlWindowsRelayChildIntake(ctx, active.host, binding, active.plan.stateBinding,
		secret, string(statusRaw))
	if !windowsRelayCapacityPausedStatusMatches(statusReply, binding, active.plan.stateBinding,
		statusCommand.Head, statusCommand.Operation) {
		return nil, errWindowsRelayCapacityIntakePause
	}
	// Recheck the protected authority after the status query; no cached
	// pre-query proof may stand in for the current Host policy.
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	defer lease.close()
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	defer clear(policy.key[:])
	commands, err := openWindowsRelayCapacityCommandJournal(control, identity, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	defer clear(commands.key[:])
	dir, err := openWindowsRelayFloorDirectoryReadOnly(control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	floor, floorErr := dir.readHostVerifiedSnapshot(owner.root)
	dir.close()
	if floorErr != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	now := time.Now().UnixMilli()
	if now <= 0 {
		return nil, errWindowsRelayCapacityIntakePause
	}
	after, err := windowsRelayCapacityProofLocked(lease, floor, identity, policy, commands,
		binding, runtime, observed, request.Nonce, uint64(now))
	session.mu.Lock()
	same := session.issued && session.genesis == "" && session.runtimeID == runtime &&
		session.binding == binding && session.secret == secret && session.capacitySequence == sequence &&
		session.capacityObservedNonce == "" && bytes.Equal(session.capacityObserved, observed)
	session.mu.Unlock()
	if err != nil || !same || !live() || owner.communityCurrent.Load() != active ||
		!active.live() || time.Since(seenAt) > 5*time.Second ||
		windowsRelayCapacityRecordString(after, "commandDigest") != request.CommandDigest ||
		windowsRelayCapacityRecordString(after, "policyDigest") != windowsRelayCapacityRecordString(proof, "policyDigest") ||
		windowsRelayCapacityRecordString(after, "currentFHead") != snapshot.F.Digest {
		return nil, errWindowsRelayCapacityIntakePause
	}
	response := windowsRelayCapacityIntakePauseResponse{Operation: "capacity-intake-pause-result",
		Nonce: request.Nonce, ObservationNonce: request.ObservationNonce, RuntimeInstanceID: runtime,
		CommandDigest: request.CommandDigest, FDigest: snapshot.F.Digest, SDigest: snapshot.S.Digest,
		CDigest: snapshot.C.Digest, PolicyDigest: windowsRelayCapacityRecordString(after, "policyDigest"),
		PausedIngress: "1"}
	responseMAC, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityIntakePauseResponseDomain,
		windowsRelayCapacityIntakePauseResponseFields(response))
	if err != nil {
		return nil, errWindowsRelayCapacityIntakePause
	}
	response.MAC = hex.EncodeToString(responseMAC)
	return json.Marshal(response)
}

func windowsRelayCapacityPausedStatusMatches(raw []byte, binding windowsRelayWorkerBinding,
	stateBinding string, head windowsRelayAuthorityHead, operation string) bool {
	var envelope struct {
		Binding      windowsRelayWorkerBinding `json:"binding"`
		StateBinding string                    `json:"stateBinding"`
		Head         windowsRelayAuthorityHead `json:"head"`
		Sample       struct {
			Mode      string `json:"mode"`
			Operation string `json:"operation"`
			Changed   bool   `json:"changed"`
			Revision  int64  `json:"revision"`
			HeadID    string `json:"headOperation"`
			Digest    string `json:"digest"`
		} `json:"sample"`
	}
	return len(raw) > 0 && json.Unmarshal(raw, &envelope) == nil &&
		envelope.Binding == binding && envelope.StateBinding == stateBinding &&
		envelope.Head == head && envelope.Sample.Mode == "paused-ingress" && !envelope.Sample.Changed &&
		envelope.Sample.Operation == operation && envelope.Sample.Revision == int64(head.Revision) &&
		envelope.Sample.HeadID == head.Operation && envelope.Sample.Digest == head.Digest
}
