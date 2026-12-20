//go:build windows

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsRestartPermitBindsExactRetiredPredecessor(t *testing.T) {
	var secret [32]byte
	secret[0] = 4
	request := relayWindowsRestartFRequest{Operation: "capacity-restart-f",
		Nonce: strings.Repeat("1", 64), ObservationNonce: strings.Repeat("2", 64),
		RuntimeInstanceID: strings.Repeat("3", 64)}
	response := relayWindowsRestartFResponse{Operation: "capacity-restart-f-result",
		Nonce: request.Nonce, ObservationNonce: request.ObservationNonce,
		RuntimeInstanceID: request.RuntimeInstanceID, Phase: "RESTART_F_INTENT",
		RenewOperationID: strings.Repeat("4", 64), IntentDigest: strings.Repeat("5", 64),
		PredecessorRetiredDigest: strings.Repeat("6", 64)}
	response.MAC = relayWindowsSchemaMAC(secret, relayWindowsRestartFResponseDomain, response.fields()...)
	wire, _ := json.Marshal(response)
	if _, ok := decodeRelayWindowsRestartFResponse(wire, request, secret); !ok {
		t.Fatal("exact signed restart intent rejected")
	}
	response.PredecessorRetiredDigest = strings.Repeat("7", 64)
	wire, _ = json.Marshal(response)
	if _, ok := decodeRelayWindowsRestartFResponse(wire, request, secret); ok {
		t.Fatal("changed retirement witness accepted with old MAC")
	}
	response.PredecessorRetiredDigest = strings.Repeat("6", 64)
	response.Phase = "RESTART_CLOSED"
	response.MAC = relayWindowsSchemaMAC(secret, relayWindowsRestartFResponseDomain, response.fields()...)
	wire, _ = json.Marshal(response)
	if _, ok := decodeRelayWindowsRestartFResponse(wire, request, secret); ok {
		t.Fatal("closed phase used as permission to mutate F")
	}
}

func TestWindowsRestartSnapshotRequiresPopulatedExactScope(t *testing.T) {
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	state := map[string]any{"wireVersion": "3", "schema": "POPULATED",
		"f": map[string]any{"revision": "2", "operation": strings.Repeat("d", 64),
			"digest": strings.Repeat("e", 64)},
		"s":             map[string]any{"relayID": binding.RelayID, "relayGeneration": binding.Generation},
		"c":             map[string]any{"commandRevision": "2", "commandDigest": strings.Repeat("f", 64)},
		"brokerBudgets": map[string]any{"state": "PINNED"}}
	raw, _ := json.Marshal(state)
	if _, _, _, _, _, ok := relayWindowsRestartLocalState(raw, binding); !ok {
		t.Fatal("populated exact restart state rejected")
	}
	state["schema"] = "EMPTY"
	raw, _ = json.Marshal(state)
	if _, _, _, _, _, ok := relayWindowsRestartLocalState(raw, binding); ok {
		t.Fatal("empty schema used as established predecessor")
	}
	state["schema"] = "POPULATED"
	state["s"].(map[string]any)["relayID"] = strings.Repeat("0", 64)
	raw, _ = json.Marshal(state)
	if _, _, _, _, _, ok := relayWindowsRestartLocalState(raw, binding); ok {
		t.Fatal("foreign Relay projection used for successor")
	}
}

func TestWindowsRestartResourceOfferCannotCrossIntent(t *testing.T) {
	var secret [32]byte
	secret[0] = 8
	binding := relayHostBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	nonce, runtime, sessionNonce := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	intent, plan := strings.Repeat("4", 64), strings.Repeat("5", 64)
	record := map[string]any{"operation": "capacity-restart-resources-result",
		"nonce": nonce, "runtimeInstanceID": runtime, "sessionNonce": sessionNonce,
		"restartIntentDigest": intent, "planDigest": plan,
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"stateBinding": strings.Repeat("6", 64),
		"handles": map[string]any{"payload": "101", "broker": "102",
			"checkpointPipe": "103", "checkpointStage": "104"}}
	wire, err := relayWindowsResourcesFrame(record, relayWindowsRestartResourcesResponseDomain, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := decodeRelayWindowsRestartResourcesOffer(wire, nonce, runtime,
		sessionNonce, intent, plan, binding, secret); err != nil {
		t.Fatalf("exact successor offer rejected: %v", err)
	}
	if _, _, _, err := decodeRelayWindowsRestartResourcesOffer(wire, nonce, runtime,
		sessionNonce, strings.Repeat("7", 64), plan, binding, secret); err == nil {
		t.Fatal("foreign restart intent reused resource offer")
	}
	delete(record, "mac")
	foreign, err := relayWindowsResourcesFrame(record, relayWindowsResourcesResponseDomain, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := decodeRelayWindowsRestartResourcesOffer(foreign, nonce, runtime,
		sessionNonce, intent, plan, binding, secret); err == nil {
		t.Fatal("first-generation offer crossed restart domain")
	}
}
