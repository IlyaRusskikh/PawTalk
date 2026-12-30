//go:build linux || windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestCommunityDisclosureHostWireExactActionsAndMAC(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = 0x11
	}
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	prior := relayCommunityAuthorityHead{Sequence: 7, OperationID: strings.Repeat("5", 64),
		AuthorityDigest: strings.Repeat("6", 64)}
	next := relayCommunityAuthorityHead{Sequence: 8, OperationID: strings.Repeat("7", 64),
		AuthorityDigest: strings.Repeat("8", 64)}
	nextSequence := int64(8)
	base := relayCommunityHostRequest{Schema: 2, Scope: scope, RuntimeID: strings.Repeat("9", 32),
		Nonce: strings.Repeat("a", 64), IssuedAtMS: 1_700_000_000_000, ExpiresAtMS: 1_700_000_005_000}
	cases := []relayCommunityHostRequest{
		{Action: "beginRuntime", Head: &prior},
		{Action: "beginMigration", Head: &prior, OperationID: next.OperationID},
		{Action: "observe", Head: &prior, RequestDigest: strings.Repeat("b", 64), ProofNonce: strings.Repeat("c", 64)},
		{Action: "prepare", Predecessor: &prior, NextSequence: &nextSequence, OperationID: next.OperationID},
		{Action: "finalize", Predecessor: &prior, Successor: &next},
		{Action: "endRuntime", Committed: &next},
	}
	migration := base
	migration.Action, migration.Head = "beginMigration", &prior
	if migration.valid() {
		t.Fatal("migration without operator operation ID accepted")
	}
	for _, variant := range cases {
		request := base
		request.Action, request.Head, request.Committed = variant.Action, variant.Head, variant.Committed
		request.Predecessor, request.Successor = variant.Predecessor, variant.Successor
		request.NextSequence, request.OperationID = variant.NextSequence, variant.OperationID
		request.RequestDigest, request.ProofNonce = variant.RequestDigest, variant.ProofNonce
		signed, err := request.signed(secret)
		if err != nil {
			t.Fatalf("%s sign: %v", request.Action, err)
		}
		encoded, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeRelayCommunityHostRequest(encoded)
		if err != nil || decoded.Action != request.Action || decoded.MAC != signed.MAC {
			t.Fatalf("%s decode: %+v %v", request.Action, decoded, err)
		}
		responseMAC, err := signed.mac(secret, true)
		if err != nil {
			t.Fatal(err)
		}
		response := relayCommunityHostResponse{Schema: 2, Action: signed.Action,
			Nonce: signed.Nonce, MAC: hex.EncodeToString(responseMAC)}
		wire, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := decodeRelayCommunityHostResponse(wire)
		if err != nil || !signed.verifyResponse(secret, verified) {
			t.Fatalf("%s response: %v", request.Action, err)
		}
		verified.Nonce = strings.Repeat("d", 64)
		if signed.verifyResponse(secret, verified) {
			t.Fatal("response replayed under another nonce")
		}
		if request.Action == "prepare" {
			const expected = "fdec794e34961c6ee4d6136a24bdcfdbe336f786b967c4fd5994c02db64c33be"
			if signed.MAC != expected {
				t.Fatalf("prepare MAC vector: %s", signed.MAC)
			}
		}
	}
	observeRequest := base
	observeRequest.Action, observeRequest.Head = "observe", &prior
	observeRequest.RequestDigest, observeRequest.ProofNonce = strings.Repeat("b", 64), strings.Repeat("c", 64)
	for _, change := range []func(*relayCommunityHostRequest){
		func(r *relayCommunityHostRequest) { r.Nonce = "bad" },
		func(r *relayCommunityHostRequest) { r.ProofNonce = "bad" },
		func(r *relayCommunityHostRequest) { r.ExpiresAtMS = r.IssuedAtMS },
		func(r *relayCommunityHostRequest) { r.ExpiresAtMS = r.IssuedAtMS + relayHostObservationMaxMillis + 1 },
	} {
		invalid := observeRequest
		change(&invalid)
		if invalid.valid() {
			t.Fatal("invalid nonce or TTL accepted")
		}
	}
	for _, invalid := range []string{
		`{"schema":2,"schema":2}`,
		`{"schema":2,"action":"prepare","scope":{},"runtimeId":"x"}`,
	} {
		if _, err := decodeRelayCommunityHostRequest([]byte(invalid)); err == nil {
			t.Fatal("invalid Host request accepted")
		}
	}
}
