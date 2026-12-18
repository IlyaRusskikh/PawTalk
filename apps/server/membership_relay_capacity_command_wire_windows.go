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

const relayWindowsCapacityPollDomain = "pawtalk/relay-capacity/windows-poll-response/v1"

type relayWindowsCapacityPollResponse struct {
	Operation         string          `json:"operation"`
	Nonce             string          `json:"nonce"`
	RuntimeInstanceID string          `json:"runtimeInstanceID"`
	Phase             string          `json:"phase"`
	CommandDigest     string          `json:"commandDigest"`
	Command           json.RawMessage `json:"command"`
	MAC               string          `json:"mac"`
}

func decodeRelayWindowsCapacityPollResponse(raw []byte, secret [32]byte, nonce,
	runtime string, binding relayHostBinding) (*relayCapacityCommand, string, error) {
	if secret == [32]byte{} || len(raw) == 0 || len(raw) > relayWindowsFrameLimit {
		return nil, "", errRelayHostObservationDenied
	}
	var response relayWindowsCapacityPollResponse
	if json.Unmarshal(raw, &response) != nil || response.Operation != "capacity-command" ||
		response.Nonce != nonce || response.RuntimeInstanceID != runtime ||
		!validHexID(response.MAC, 64) || !validHexID(response.CommandDigest, 64) {
		return nil, "", errRelayHostObservationDenied
	}
	canonical, _ := json.Marshal(response)
	if !bytes.Equal(canonical, raw) {
		return nil, "", errRelayHostObservationDenied
	}
	want := relayWindowsSchemaMAC(secret, relayWindowsCapacityPollDomain,
		response.Operation, response.Nonce, response.RuntimeInstanceID, response.Phase, response.CommandDigest)
	if !hmac.Equal([]byte(response.MAC), []byte(want)) {
		return nil, "", errRelayHostObservationDenied
	}
	if response.Phase == "IDLE" {
		if response.CommandDigest != relayCapacityZeroDigest || !bytes.Equal(response.Command, []byte("null")) {
			return nil, "", errRelayHostObservationDenied
		}
		return nil, "IDLE", nil
	}
	var state string
	switch response.Phase {
	case "DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED":
		state = "DRAIN"
	case "OPEN_INTENT", "OPEN_CONFIRMED":
		state = "OPEN"
	default:
		return nil, "", errRelayHostObservationDenied
	}
	command, err := decodeRelayCapacityCommand(response.Command)
	if err != nil || command.digest != response.CommandDigest ||
		relayCapacityString(command.record, "desiredState") != state ||
		relayCapacityString(command.record, "runtimeInstanceID") != runtime ||
		relayCapacityString(command.record, "relayID") != binding.RelayID ||
		relayCapacityString(command.record, "relayGeneration") != binding.Generation {
		return nil, "", errRelayHostObservationDenied
	}
	return command, response.Phase, nil
}

// Polling transfers only the Host's durable command descriptor. It does not
// supply the independent current F/P/H/M/A/S/C proof required before OPEN.
func (session *relayWindowsOrdinaryAuthoritySession) pollCapacityCommand(ctx context.Context) (
	*relayCapacityCommand, string, error) {
	if session == nil || session.client == nil || session.secret == [32]byte{} ||
		session.genesis != "" || !session.binding.valid() || ctx == nil || ctx.Err() != nil {
		return nil, "", errRelayHostObservationDenied
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [32]byte{} {
		return nil, "", errRelayHostObservationDenied
	}
	request, _ := json.Marshal(struct {
		Operation string `json:"operation"`
		Nonce     string `json:"nonce"`
	}{"capacity-poll", hex.EncodeToString(nonce[:])})
	reply, err := session.client.exchangeFrame(ctx, request)
	if err != nil || !session.client.discovery.current() || ctx.Err() != nil {
		return nil, "", errRelayHostObservationDenied
	}
	return decodeRelayWindowsCapacityPollResponse(reply, session.secret, hex.EncodeToString(nonce[:]),
		session.client.discovery.runtimeID, session.binding)
}
