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

const relayWindowsCapacityDrainedRequestDomain = "pawtalk/relay-capacity/windows-drained-request/v1"
const relayWindowsCapacityDrainedResponseDomain = "pawtalk/relay-capacity/windows-drained-response/v1"

type relayWindowsCapacityDrainedFrame struct {
	Operation         string `json:"operation"`
	Nonce             string `json:"nonce"`
	RuntimeInstanceID string `json:"runtimeInstanceID"`
	CommandRevision   string `json:"commandRevision"`
	CommandDigest     string `json:"commandDigest"`
	OperationID       string `json:"operationID"`
	State             string `json:"state"`
	MAC               string `json:"mac"`
}

func (frame relayWindowsCapacityDrainedFrame) fields() []string {
	return []string{frame.Operation, frame.Nonce, frame.RuntimeInstanceID,
		frame.CommandRevision, frame.CommandDigest, frame.OperationID, frame.State}
}

func decodeRelayWindowsCapacityDrainedResponse(reply []byte, request relayWindowsCapacityDrainedFrame,
	secret [32]byte) error {
	if len(reply) == 0 || len(reply) > relayWindowsFrameLimit || secret == [32]byte{} {
		return errRelayHostObservationDenied
	}
	var response relayWindowsCapacityDrainedFrame
	if json.Unmarshal(reply, &response) != nil || response.Operation != "capacity-drained-accepted" ||
		response.Nonce != request.Nonce || response.RuntimeInstanceID != request.RuntimeInstanceID ||
		response.CommandRevision != request.CommandRevision || response.CommandDigest != request.CommandDigest ||
		response.OperationID != request.OperationID || response.State != "CLOSED" ||
		!validHexID(response.MAC, 64) {
		return errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(response)
	if !bytes.Equal(reply, canonical) {
		return errRelayHostObservationDenied
	}
	want := relayWindowsSchemaMAC(secret, relayWindowsCapacityDrainedResponseDomain, response.fields()...)
	if !hmac.Equal([]byte(response.MAC), []byte(want)) {
		return errRelayHostObservationDenied
	}
	return nil
}

// The caller must first complete drainManaged for this exact command. A Host
// acceptance is durable confirmation of DRAINED, never permission to reopen.
func (session *relayWindowsOrdinaryAuthoritySession) acknowledgeCapacityDrained(ctx context.Context,
	command *relayCapacityCommand) error {
	if session == nil || session.client == nil || session.secret == [32]byte{} ||
		session.genesis != "" || ctx == nil || ctx.Err() != nil || command == nil ||
		relayCapacityString(command.record, "desiredState") != "DRAIN" ||
		relayCapacityString(command.record, "runtimeInstanceID") != session.client.discovery.runtimeID ||
		relayCapacityString(command.record, "relayID") != session.binding.RelayID ||
		relayCapacityString(command.record, "relayGeneration") != session.binding.Generation {
		return errRelayHostObservationDenied
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return errRelayHostObservationDenied
	}
	request := relayWindowsCapacityDrainedFrame{Operation: "capacity-drained", Nonce: hex.EncodeToString(nonce[:]),
		RuntimeInstanceID: session.client.discovery.runtimeID,
		CommandRevision:   relayCapacityString(command.record, "commandRevision"),
		CommandDigest:     command.digest,
		OperationID:       relayCapacityString(command.record, "operationID"), State: "CLOSED"}
	request.MAC = relayWindowsSchemaMAC(session.secret, relayWindowsCapacityDrainedRequestDomain, request.fields()...)
	raw, err := json.Marshal(request)
	if err != nil || len(raw) > relayWindowsFrameLimit {
		return errRelayHostObservationDenied
	}
	reply, err := session.client.exchangeFrame(ctx, raw)
	if err != nil || ctx.Err() != nil || !session.client.discovery.current() {
		return errRelayHostObservationDenied
	}
	return decodeRelayWindowsCapacityDrainedResponse(reply, request, session.secret)
}
