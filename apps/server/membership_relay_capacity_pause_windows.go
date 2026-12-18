//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"
)

const relayWindowsCapacityPauseRequestDomain = "pawtalk/relay-capacity/windows-intake-pause-request/v1"
const relayWindowsCapacityPauseResponseDomain = "pawtalk/relay-capacity/windows-intake-pause-response/v1"

type relayWindowsCapacityPauseRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	MAC               string `json:"mac"`
}

func (request relayWindowsCapacityPauseRequest) fields() []string {
	return []string{request.Operation, request.Nonce, request.ObservationNonce,
		request.RuntimeInstanceID, request.CommandRevision, request.CommandDigest, request.OperationID}
}

type relayWindowsCapacityPauseResponse struct {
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

func (response relayWindowsCapacityPauseResponse) fields() []string {
	return []string{response.Operation, response.Nonce, response.ObservationNonce,
		response.RuntimeInstanceID, response.CommandDigest, response.FDigest,
		response.SDigest, response.CDigest, response.PolicyDigest, response.PausedIngress}
}

func relayWindowsPauseLocalHeads(raw []byte) (string, string, string, string, bool) {
	var observation map[string]any
	if json.Unmarshal(raw, &observation) != nil || relayCapacityString(observation, "wireVersion") != "3" {
		return "", "", "", "", false
	}
	f, fok := observation["f"].(map[string]any)
	s, sok := observation["s"].(map[string]any)
	c, cok := observation["c"].(map[string]any)
	if !fok || !sok || !cok {
		return "", "", "", "", false
	}
	fDigest, sDigest := relayCapacityString(f, "digest"), relayCapacityString(s, "capacityHeadDigest")
	cDigest, policyDigest := relayCapacityString(c, "commandDigest"), relayCapacityString(s, "policyDigest")
	return fDigest, sDigest, cDigest, policyDigest,
		validHexID(fDigest, 64) && validHexID(sDigest, 64) &&
			validHexID(cDigest, 64) && validHexID(policyDigest, 64)
}

// Host independently checks the exact installed status lane, current policy
// and signed observation. A signed Server observation alone never attests pause.
func (session *relayWindowsOrdinaryAuthoritySession) requireCapacityPaused(
	store *membershipStore, command *relayCapacityCommand) error {
	if session == nil || session.client == nil || store == nil || command == nil ||
		session.secret == [32]byte{} || session.genesis != "" ||
		!session.client.discovery.current() ||
		relayCapacityString(command.record, "desiredState") != "OPEN" ||
		!relayWindowsCapacityCommandBound(command, session.binding,
			session.client.discovery.runtimeID,
			relayWindowsCapacityPlanSessionNonce(session.secret, session.client.discovery.runtimeID)) {
		return errRelayCapacityLifecycle
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	observationNonce, err := session.observeCapacityNonceMode(ctx, store, true)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return errRelayCapacityLifecycle
	}
	request := relayWindowsCapacityPauseRequest{Operation: "capacity-intake-pause",
		Nonce: hex.EncodeToString(nonce[:]), ObservationNonce: observationNonce,
		RuntimeInstanceID: session.client.discovery.runtimeID,
		CommandRevision:   relayCapacityString(command.record, "commandRevision"),
		CommandDigest:     command.digest, OperationID: relayCapacityString(command.record, "operationID")}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsCapacityPauseRequestDomain, request.fields()...)
	raw, err := json.Marshal(request)
	if err != nil || len(raw) > relayWindowsFrameLimit {
		return errRelayCapacityLifecycle
	}
	reply, err := session.client.exchangeFrame(ctx, raw)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() || len(reply) > relayWindowsFrameLimit {
		return errRelayCapacityLifecycle
	}
	var response relayWindowsCapacityPauseResponse
	if json.Unmarshal(reply, &response) != nil || response.Operation != "capacity-intake-pause-result" ||
		response.Nonce != request.Nonce || response.ObservationNonce != observationNonce ||
		response.RuntimeInstanceID != request.RuntimeInstanceID ||
		response.CommandDigest != request.CommandDigest || response.PausedIngress != "1" ||
		!validHexID(response.MAC, 64) {
		return errRelayCapacityLifecycle
	}
	canonical, _ := json.Marshal(response)
	if !bytes.Equal(canonical, reply) || !hmac.Equal([]byte(response.MAC),
		[]byte(relayWindowsSchemaMAC(session.secret, relayWindowsCapacityPauseResponseDomain, response.fields()...))) {
		return errRelayCapacityLifecycle
	}
	current, err := readRelayWindowsCapacityProofObservation(ctx, store, session.binding)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	f, s, c, policy, ok := relayWindowsPauseLocalHeads(current)
	if !ok || response.FDigest != f || response.SDigest != s ||
		response.CDigest != c || response.PolicyDigest != policy {
		return errRelayCapacityLifecycle
	}
	return nil
}
