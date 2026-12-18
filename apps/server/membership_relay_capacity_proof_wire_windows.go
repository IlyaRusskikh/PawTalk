//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

const relayWindowsCapacityProofRequestDomain = "pawtalk/relay-capacity/windows-proof-request/v1"
const relayWindowsCapacityProofResponseDomain = "pawtalk/relay-capacity/windows-proof-response/v1"
const relayWindowsCapacityProofDigestDomain = "pawtalk/relay-capacity/windows-proof-content/v1"

type relayWindowsCapacityProofRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	MAC               string `json:"mac"`
}

func (request relayWindowsCapacityProofRequest) fields() []string {
	return []string{request.Operation, request.Nonce, request.ObservationNonce, request.RuntimeInstanceID,
		request.CommandRevision, request.CommandDigest, request.OperationID}
}

type relayWindowsCapacityProofResponse struct {
	Operation         string          `json:"operation"`
	Nonce             string          `json:"nonce"`
	ObservationNonce  string          `json:"observationNonce"`
	RuntimeInstanceID string          `json:"runtimeInstanceID"`
	CommandDigest     string          `json:"commandDigest"`
	ProofDigest       string          `json:"proofDigest"`
	Proof             json.RawMessage `json:"proof"`
	MAC               string          `json:"mac"`
}

func (response relayWindowsCapacityProofResponse) fields() []string {
	return []string{response.Operation, response.Nonce, response.ObservationNonce,
		response.RuntimeInstanceID, response.CommandDigest, response.ProofDigest}
}

func decodeRelayWindowsCapacityProofResponse(raw []byte, request relayWindowsCapacityProofRequest,
	secret [32]byte, command *relayCapacityCommand, priorProjection []byte,
	localF relayHostAuthorityHead, nowMS uint64) (*relayCapacityProofContent, error) {
	if len(raw) == 0 || len(raw) > relayWindowsFrameLimit || secret == [32]byte{} || command == nil {
		return nil, errRelayHostObservationDenied
	}
	var response relayWindowsCapacityProofResponse
	if json.Unmarshal(raw, &response) != nil || response.Operation != "capacity-proof-result" ||
		response.Nonce != request.Nonce || response.ObservationNonce != request.ObservationNonce ||
		response.RuntimeInstanceID != request.RuntimeInstanceID ||
		response.CommandDigest != request.CommandDigest || !validHexID(response.ProofDigest, 64) ||
		!validHexID(response.MAC, 64) {
		return nil, errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(response)
	if !bytes.Equal(canonical, raw) ||
		response.ProofDigest != relayCapacityDigest(relayWindowsCapacityProofDigestDomain, response.Proof) {
		return nil, errRelayHostObservationDenied
	}
	want := relayWindowsSchemaMAC(secret, relayWindowsCapacityProofResponseDomain, response.fields()...)
	if !hmac.Equal([]byte(response.MAC), []byte(want)) {
		return nil, errRelayHostObservationDenied
	}
	proof, err := decodeRelayCapacityProofContent(response.Proof, command, request.Nonce, priorProjection, nowMS)
	if err != nil || relayCapacityString(proof.record, "currentFRevision") != strconv.FormatInt(localF.Revision, 10) ||
		relayCapacityString(proof.record, "currentFOperation") != localF.Operation ||
		relayCapacityString(proof.record, "currentFHead") != localF.Digest {
		return nil, errRelayHostObservationDenied
	}
	return proof, nil
}

// A fresh signed F/S/C observation and the Host's independently verified
// P/H/M/A/C/F state are both required. The resulting content still needs the
// managed driver's current-policy and local-owner qualification before OPEN.
func (session *relayWindowsOrdinaryAuthoritySession) getCapacityProof(ctx context.Context,
	store *membershipStore, command *relayCapacityCommand, localF relayHostAuthorityHead,
	priorProjection []byte, clock func() time.Time) (*relayCapacityProofContent, error) {
	if session == nil || session.client == nil || session.secret == [32]byte{} || session.genesis != "" ||
		store == nil || command == nil || clock == nil || ctx == nil || ctx.Err() != nil ||
		!localF.valid() || !session.binding.valid() ||
		relayCapacityString(command.record, "desiredState") != "OPEN" ||
		relayCapacityString(command.record, "runtimeInstanceID") != session.client.discovery.runtimeID ||
		relayCapacityString(command.record, "relayID") != session.binding.RelayID ||
		relayCapacityString(command.record, "relayGeneration") != session.binding.Generation ||
		relayCapacityString(command.record, "hostAuthorityHead") != localF.Digest {
		return nil, errRelayHostObservationDenied
	}
	observedNonce, err := session.observeCapacityNonceMode(ctx, store, true)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return nil, errRelayHostObservationDenied
	}
	request := relayWindowsCapacityProofRequest{Operation: "capacity-proof", Nonce: hex.EncodeToString(nonce[:]),
		ObservationNonce: observedNonce, RuntimeInstanceID: session.client.discovery.runtimeID,
		CommandRevision: relayCapacityString(command.record, "commandRevision"),
		CommandDigest:   command.digest, OperationID: relayCapacityString(command.record, "operationID")}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsCapacityProofRequestDomain, request.fields()...)
	raw, err := json.Marshal(request)
	if err != nil || len(raw) > relayWindowsFrameLimit {
		return nil, errRelayHostObservationDenied
	}
	reply, err := session.client.exchangeFrame(ctx, raw)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() {
		return nil, errRelayHostObservationDenied
	}
	now := clock().UnixMilli()
	if now <= 0 {
		return nil, errRelayHostObservationDenied
	}
	return decodeRelayWindowsCapacityProofResponse(reply, request, session.secret, command,
		priorProjection, localF, uint64(now))
}
