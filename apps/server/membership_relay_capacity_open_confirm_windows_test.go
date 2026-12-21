//go:build windows

package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestWindowsOpenConfirmRejectsForeignOrUnconfirmedHost(t *testing.T) {
	var secret [32]byte
	secret[0] = 9
	request := relayWindowsCapacityOpenConfirmRequest{Operation: "capacity-open-confirm",
		Nonce: strings.Repeat("a", 64), ObservationNonce: strings.Repeat("b", 64),
		RuntimeInstanceID: strings.Repeat("c", 64), CommandRevision: "2",
		CommandDigest: strings.Repeat("d", 64), OperationID: strings.Repeat("e", 64)}
	response := relayWindowsCapacityOpenConfirmResponse{Operation: "capacity-open-confirm-result",
		Nonce: request.Nonce, ObservationNonce: request.ObservationNonce,
		RuntimeInstanceID: request.RuntimeInstanceID, CommandDigest: request.CommandDigest,
		Phase: "OPEN_CONFIRMED"}
	response.MAC = relayWindowsSchemaMAC(secret, relayWindowsCapacityOpenConfirmResponseDomain, response.fields()...)
	wire, _ := json.Marshal(response)
	if !decodeRelayWindowsOpenConfirmResponse(wire, request, secret) {
		t.Fatal("exact confirmed Host response rejected")
	}
	response.Phase = "OPEN_INTENT"
	response.MAC = relayWindowsSchemaMAC(secret, relayWindowsCapacityOpenConfirmResponseDomain, response.fields()...)
	wire, _ = json.Marshal(response)
	if decodeRelayWindowsOpenConfirmResponse(wire, request, secret) {
		t.Fatal("unconfirmed Host response accepted")
	}
	response.Phase = "OPEN_CONFIRMED"
	response.MAC = relayWindowsSchemaMAC(secret, relayWindowsCapacityOpenConfirmResponseDomain, response.fields()...)
	response.RuntimeInstanceID = strings.Repeat("f", 64)
	wire, _ = json.Marshal(response)
	if decodeRelayWindowsOpenConfirmResponse(wire, request, secret) {
		t.Fatal("foreign process response accepted")
	}
}

func TestWindowsOpenConfirmationRequiresExactCommittedPolicyRevision(t *testing.T) {
	for _, candidate := range []struct {
		command, capacity uint64
		allowed           bool
	}{
		{2, 1, true}, {4, 2, true}, {6, 3, true}, {1, 1, false}, {3, 2, false},
		{5, 3, false}, {4, 1, false}, {4, 3, false}, {6, 2, false},
	} {
		command := &relayCapacityCommand{revision: candidate.command,
			record: map[string]any{"desiredState": "OPEN",
				"capacityRevision": strconv.FormatUint(candidate.capacity, 10)}}
		if relayWindowsCapacityConfirmableOpen(command) != candidate.allowed {
			t.Fatalf("confirmation eligibility mismatch for command %d / policy %d",
				candidate.command, candidate.capacity)
		}
		command.record["desiredState"] = "DRAIN"
		if relayWindowsCapacityConfirmableOpen(command) {
			t.Fatal("DRAIN accepted as an OPEN confirmation")
		}
	}
}
