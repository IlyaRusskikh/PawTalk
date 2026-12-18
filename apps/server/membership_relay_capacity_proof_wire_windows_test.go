//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRelayWindowsCapacityProofRequiresExactSignedContent(t *testing.T) {
	proof, command, nonce, _ := testRelayCapacityProofContent(t)
	var secret [32]byte
	for index := range secret {
		secret[index] = byte(index + 1)
	}
	request := relayWindowsCapacityProofRequest{Operation: "capacity-proof", Nonce: nonce,
		ObservationNonce:  strings.Repeat("b", 64),
		RuntimeInstanceID: relayCapacityString(command.record, "runtimeInstanceID"),
		CommandRevision:   relayCapacityString(command.record, "commandRevision"),
		CommandDigest:     command.digest, OperationID: relayCapacityString(command.record, "operationID")}
	proofRaw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	response := relayWindowsCapacityProofResponse{Operation: "capacity-proof-result", Nonce: request.Nonce,
		ObservationNonce: request.ObservationNonce, RuntimeInstanceID: request.RuntimeInstanceID,
		CommandDigest: request.CommandDigest, ProofDigest: relayCapacityDigest(relayWindowsCapacityProofDigestDomain, proofRaw),
		Proof: proofRaw}
	encode := func(value relayWindowsCapacityProofResponse) []byte {
		t.Helper()
		value.MAC = relayWindowsSchemaMAC(secret, relayWindowsCapacityProofResponseDomain, value.fields()...)
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	localF := relayHostAuthorityHead{Revision: 3, Operation: strings.Repeat("c", 64),
		Digest: relayCapacityString(command.record, "hostAuthorityHead")}
	raw := encode(response)
	if result, err := decodeRelayWindowsCapacityProofResponse(raw, request, secret, command, nil, localF, 12000); err != nil || result == nil || result.record["commandDigest"] != command.digest {
		t.Fatalf("exact Host proof rejected: %v", err)
	}
	for name, change := range map[string]func(*relayWindowsCapacityProofResponse){
		"request nonce": func(r *relayWindowsCapacityProofResponse) { r.Nonce = strings.Repeat("d", 64) },
		"observation":   func(r *relayWindowsCapacityProofResponse) { r.ObservationNonce = strings.Repeat("d", 64) },
		"runtime":       func(r *relayWindowsCapacityProofResponse) { r.RuntimeInstanceID = strings.Repeat("d", 64) },
		"command":       func(r *relayWindowsCapacityProofResponse) { r.CommandDigest = strings.Repeat("d", 64) },
		"content": func(r *relayWindowsCapacityProofResponse) {
			r.Proof = bytes.Replace(r.Proof, []byte(`"kind":"CAPACITY_PROOF"`), []byte(`"kind":"OTHER"`), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := response
			change(&changed)
			if _, err := decodeRelayWindowsCapacityProofResponse(encode(changed), request, secret,
				command, nil, localF, 12000); err == nil {
				t.Fatal("foreign or changed proof accepted")
			}
		})
	}
	foreign := localF
	foreign.Digest = strings.Repeat("d", 64)
	if _, err := decodeRelayWindowsCapacityProofResponse(raw, request, secret, command, nil, foreign, 12000); err == nil {
		t.Fatal("proof for foreign current F accepted")
	}
}
