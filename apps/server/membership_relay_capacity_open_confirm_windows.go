//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
)

const relayWindowsCapacityOpenConfirmRequestDomain = "pawtalk/relay-capacity/windows-open-confirm-request/v1"
const relayWindowsCapacityOpenConfirmResponseDomain = "pawtalk/relay-capacity/windows-open-confirm-response/v1"

type relayWindowsCapacityOpenConfirmRequest struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	MAC               string `json:"mac"`
}

func (request relayWindowsCapacityOpenConfirmRequest) fields() []string {
	return []string{request.Operation, request.Nonce, request.ObservationNonce,
		request.RuntimeInstanceID, request.CommandRevision, request.CommandDigest, request.OperationID}
}

type relayWindowsCapacityOpenConfirmResponse struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	ObservationNonce  string `json:"observationNonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandDigest     string `json:"commandDigest"`
	Phase             string `json:"phase"`
	MAC               string `json:"mac"`
}

func decodeRelayWindowsOpenConfirmResponse(reply []byte,
	request relayWindowsCapacityOpenConfirmRequest, secret [32]byte) bool {
	if len(reply) == 0 || len(reply) > relayWindowsFrameLimit || secret == [32]byte{} {
		return false
	}
	var response relayWindowsCapacityOpenConfirmResponse
	if json.Unmarshal(reply, &response) != nil || response.Operation != "capacity-open-confirm-result" ||
		response.Nonce != request.Nonce || response.ObservationNonce != request.ObservationNonce ||
		response.RuntimeInstanceID != request.RuntimeInstanceID ||
		response.CommandDigest != request.CommandDigest || response.Phase != "OPEN_CONFIRMED" ||
		!validHexID(response.MAC, 64) {
		return false
	}
	canonical, _ := json.Marshal(response)
	return bytes.Equal(reply, canonical) && hmac.Equal([]byte(response.MAC),
		[]byte(relayWindowsSchemaMAC(secret, relayWindowsCapacityOpenConfirmResponseDomain, response.fields()...)))
}

func (response relayWindowsCapacityOpenConfirmResponse) fields() []string {
	return []string{response.Operation, response.Nonce, response.ObservationNonce,
		response.RuntimeInstanceID, response.CommandDigest, response.Phase}
}

func relayWindowsCapacityConfirmableOpen(command *relayCapacityCommand) bool {
	if command == nil || relayCapacityString(command.record, "desiredState") != "OPEN" {
		return false
	}
	return command.revision == 2 && relayCapacityString(command.record, "capacityRevision") == "1" ||
		command.revision == 4 && relayCapacityString(command.record, "capacityRevision") == "2"
}

// Confirmation is a distinct durable Host transition after each S/C OPEN
// commit. This reply does not open Relay: the managed driver must obtain a
// fresh Host proof and recheck exact S/C before publishing an owner.
func (session *relayWindowsOrdinaryAuthoritySession) confirmCapacityOpen(
	ctx context.Context, store *membershipStore, command *relayCapacityCommand) error {
	if session == nil || session.client == nil || session.secret == [32]byte{} ||
		store == nil || command == nil || ctx == nil || ctx.Err() != nil ||
		session.genesis != "" || !session.client.discovery.current() ||
		!relayWindowsCapacityConfirmableOpen(command) ||
		!relayWindowsCapacityCommandBound(command, session.binding,
			session.client.discovery.runtimeID,
			relayWindowsCapacityPlanSessionNonce(session.secret, session.client.discovery.runtimeID)) {
		return errRelayCapacityLifecycle
	}
	observationNonce, err := session.observeCapacityNonceMode(ctx, store, true)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	observation, err := readRelayWindowsCapacityProofObservation(ctx, store, session.binding)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	_, _, cDigest, _, populated := relayWindowsPauseLocalHeads(observation)
	if !populated || cDigest != command.digest {
		return errRelayCapacityLifecycle
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return errRelayCapacityLifecycle
	}
	request := relayWindowsCapacityOpenConfirmRequest{Operation: "capacity-open-confirm",
		Nonce: hex.EncodeToString(nonce[:]), ObservationNonce: observationNonce,
		RuntimeInstanceID: session.client.discovery.runtimeID,
		CommandRevision:   relayCapacityString(command.record, "commandRevision"),
		CommandDigest:     command.digest, OperationID: relayCapacityString(command.record, "operationID")}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsCapacityOpenConfirmRequestDomain, request.fields()...)
	wire, err := json.Marshal(request)
	if err != nil || len(wire) > relayWindowsFrameLimit {
		return errRelayCapacityLifecycle
	}
	reply, err := session.client.exchangeFrame(ctx, wire)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() || len(reply) > relayWindowsFrameLimit {
		return errRelayCapacityLifecycle
	}
	if !decodeRelayWindowsOpenConfirmResponse(reply, request, session.secret) {
		return errRelayCapacityLifecycle
	}
	return nil
}
