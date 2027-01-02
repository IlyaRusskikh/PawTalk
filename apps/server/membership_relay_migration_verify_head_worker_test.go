package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func testRelayMigrationVerifyHead(t *testing.T, room string, frame relayPreacceptPlanFrame,
	protocol int, accepted bool) {
	t.Helper()
	frame.Operation = frame.Head.Operation
	frame.Successor = nil
	decoded, err := hex.DecodeString(frame.Key)
	if err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	copy(secret[:], decoded)
	requestDomain, responseDomain := relayPreacceptVerifyHeadRequestDomain, relayPreacceptVerifyHeadResponseDomain
	if protocol == 5 {
		requestDomain, responseDomain = relayDecisionVerifyHeadRequestDomain, relayDecisionVerifyHeadResponseDomain
	} else if protocol == 6 {
		requestDomain, responseDomain = relaySuccessorPreKeyVerifyHeadRequestDomain, relaySuccessorPreKeyVerifyHeadResponseDomain
	} else if protocol == 7 {
		requestDomain, responseDomain = relayV2BudgetVerifyHeadRequestDomain, relayV2BudgetVerifyHeadResponseDomain
	} else if protocol == 8 {
		requestDomain, responseDomain = relayF7LeaseMarkerVerifyHeadRequestDomain, relayF7LeaseMarkerVerifyHeadResponseDomain
	}
	mac, err := relayHostMAC(secret, append([]string{requestDomain}, relayPreacceptPlanFields(frame)...)...)
	if err != nil {
		t.Fatal(err)
	}
	frame.MAC = hex.EncodeToString(mac)
	input, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err = runRelayMigrationVerifyHeadWorker(t.Context(), room,
		bytes.NewReader(append(input, '\n')), &output, protocol)
	if !accepted {
		if err == nil || output.Len() != 0 {
			t.Fatalf("unverified protocol %d head returned a receipt: %v %s", protocol, err, output.Bytes())
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	kind := "preaccept-verify-head"
	if protocol == 5 {
		kind = "decision-verify-head"
	} else if protocol == 6 {
		kind = "successor-prekey-verify-head"
	} else if protocol == 7 {
		kind = "v2-budget-verify-head"
	} else if protocol == 8 {
		kind = "f7-lease-marker-verify-head"
	}
	if standalone := callStandaloneRelayMigrationWorker(t, room, kind, input); !bytes.Equal(output.Bytes(), standalone) {
		t.Fatalf("standalone verified head receipt changed: %s", standalone)
	}
	var response relayPreacceptPlanFrame
	if json.Unmarshal(bytes.TrimSpace(output.Bytes()), &response) != nil ||
		response.Binding != frame.Binding || response.Head != frame.Head ||
		response.Operation != frame.Operation || response.Nonce != frame.Nonce ||
		response.Key != "" || response.Successor != nil {
		t.Fatalf("wrong verified head response: %s", output.Bytes())
	}
	want, err := relayHostMAC(secret, append([]string{responseDomain}, relayPreacceptPlanFields(response)...)...)
	proof, decodeErr := hex.DecodeString(response.MAC)
	if err != nil || decodeErr != nil || !bytes.Equal(want, proof) {
		t.Fatal("verified head response MAC changed")
	}
}
