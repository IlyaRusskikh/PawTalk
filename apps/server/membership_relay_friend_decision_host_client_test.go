//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFriendDecisionHostClientRequiresExactSignedCurrentRow(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
		CutoverDigest: strings.Repeat("e", 64), RelayID: binding.RelayID, GenerationID: binding.Generation}
	head := relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x71
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	now := time.UnixMilli(1_800_000_000_000)
	requester, requestID, digest, clientNonce := strings.Repeat("2", 64), strings.Repeat("3", 64),
		strings.Repeat("4", 64), strings.Repeat("5", 64)
	decision := friendDecisionVerifyHead{RequesterID: requester, RequestID: requestID,
		FriendRequestDigest: digest, RecipientID: strings.Repeat("6", 64),
		CurrentDeviceID: strings.Repeat("7", 64), Epoch: 1, HeadDigest: strings.Repeat("8", 64), Phase: "ACTIVE"}
	var change func(*relayFriendDecisionHostResponse)
	var firstRequest relayFriendDecisionHostRequest
	var firstResponse relayFriendDecisionHostResponse
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string                         `json:"operation"`
			Request   relayFriendDecisionHostRequest `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != "friend-decision-observe" {
			t.Fatal("unexpected Host operation")
		}
		request := envelope.Request
		want, err := request.mac(secret, "")
		got, decodeErr := hex.DecodeString(request.MAC)
		if err != nil || decodeErr != nil || !strings.EqualFold(hex.EncodeToString(want), hex.EncodeToString(got)) {
			t.Fatal("Host request MAC changed")
		}
		artifact := relayFriendDecisionHostAttestation{Schema: 1, Scope: scope, Head: head,
			Decision: decision, ClientNonce: clientNonce, ExpiresAtMS: request.ExpiresAtMS,
			IssuerKeyID: publicKeyID(public)}
		frame, err := artifact.frame()
		if err != nil {
			t.Fatal(err)
		}
		artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
		mac, err := request.mac(secret, artifact.Signature)
		if err != nil {
			t.Fatal(err)
		}
		response := relayFriendDecisionHostResponse{Version: 1, Nonce: request.Nonce,
			Attestation: artifact, MAC: hex.EncodeToString(mac)}
		if firstRequest.Version == 0 {
			firstRequest, firstResponse = request, response
		}
		if change != nil {
			change(&response)
		}
		return json.Marshal(response)
	}
	call := func() (relayFriendDecisionHostAttestation, error) {
		return queryFriendDecisionHostObserve(t.Context(), binding, scope, head,
			requester, requestID, digest, clientNonce, secret, public,
			func() time.Time { return now }, exchange)
	}
	if proof, err := call(); err != nil || proof.Decision != decision {
		t.Fatalf("valid Host decision denied: %+v %v", proof, err)
	}
	for name, mutate := range map[string]func(*relayFriendDecisionHostResponse){
		"former holder": func(r *relayFriendDecisionHostResponse) {
			r.Attestation.Decision.CurrentDeviceID = strings.Repeat("9", 64)
		},
		"wrong nonce":       func(r *relayFriendDecisionHostResponse) { r.Nonce = strings.Repeat("0", 64) },
		"changed signature": func(r *relayFriendDecisionHostResponse) { r.Attestation.Signature = strings.Repeat("A", 86) },
		"wrong MAC":         func(r *relayFriendDecisionHostResponse) { r.MAC = strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			change = mutate
			if _, err := call(); err == nil {
				t.Fatal("changed Host result accepted")
			}
		})
	}
	change = nil
	if firstRequest.verifyResponse(secret, public, firstResponse, firstRequest.ExpiresAtMS) {
		t.Fatal("expired Host proof accepted")
	}
}

func TestFriendDecisionHostIssuerRequiresExactProtectedInstalledScope(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	binding, _, secret, _ := relayHostObservationFixture()
	scope, err := friendDecisionInstalledScope(t.Context(), fixture.runtime.store.db, binding)
	if err != nil || scope.Project != binding.Project || scope.ServerID != fixture.runtime.serverID ||
		scope.CutoverDigest != fixture.runtime.cutoverDigest ||
		scope.RelayID != binding.RelayID || scope.GenerationID != binding.Generation {
		t.Fatalf("installed scope refused: %+v %v", scope, err)
	}
	wrong := binding
	wrong.Generation = strings.Repeat("f", 64)
	if _, err := friendDecisionInstalledScope(t.Context(), fixture.runtime.store.db, wrong); err == nil {
		t.Fatal("foreign generation accepted as installed room")
	}
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := &relayMailboxHTTPHandler{mailbox: relayDeviceMailbox{gate: fixture.gate}}
	exchange := func(context.Context, []byte) ([]byte, error) { return nil, errFriendDecisionHostClient }
	if err := attachFriendDecisionHostIssuer(handler, binding, scope, secret, public, time.Now, exchange); err == nil {
		t.Fatal("v3 room acquired v5 decision issuer")
	}
	if handler.mailbox.friendDecisionHostObserve != nil {
		t.Fatal("rejected attachment still advertised Host observation")
	}
	authority := fixture.gate.authority
	tx, err := authority.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	v4, err := authority.planRelayPreacceptMigration(t.Context(), tx, fixture.initial, strings.Repeat("d", 64))
	_ = tx.Rollback()
	if err != nil || authority.commitPreparedRelayPreacceptMigration(t.Context(), fixture.initial, v4) != nil {
		t.Fatal("v4 Host migration failed", err)
	}
	fixture.host.confirmed, fixture.gate.authority.protocol = v4, 4
	authority.protocol = 4
	tx, err = authority.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	v5, err := authority.planRelayDecisionHeadMigration(t.Context(), tx, v4, strings.Repeat("e", 64))
	_ = tx.Rollback()
	if err != nil || authority.commitPreparedRelayDecisionHeadMigration(t.Context(), v4, v5) != nil {
		t.Fatal("v5 Host migration failed", err)
	}
	fixture.host.confirmed, fixture.gate.authority.protocol = v5, 5
	if err := attachFriendDecisionHostIssuer(handler, binding, scope, secret, public, time.Now, exchange); err != nil ||
		handler.mailbox.friendDecisionHostObserve == nil {
		t.Fatalf("clean v5 room failed to attach Host issuer: %v", err)
	}
}

func TestFriendDecisionHostPythonMACVector(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	request := relayFriendDecisionHostRequest{Version: 1,
		Binding: relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
			Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)},
		Scope: relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("d", 32),
			CutoverDigest: strings.Repeat("e", 64), RelayID: strings.Repeat("a", 64),
			GenerationID: strings.Repeat("b", 64)},
		Head:        relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)},
		RequesterID: strings.Repeat("2", 64), RequestID: strings.Repeat("3", 64),
		FriendRequestDigest: strings.Repeat("4", 64), ClientNonce: strings.Repeat("5", 64),
		Nonce: strings.Repeat("0", 64), IssuedAtMS: 1_800_000_000_000,
		ExpiresAtMS: 1_800_000_005_000}
	for _, entry := range []struct{ signature, expected string }{
		{"", "30554bc556cb8a4e4cdea51b28698e9cce526a641aadf733a3acf9d578ac4178"},
		{strings.Repeat("A", 86), "c67f87aff1f2a1f1e629d065d6996db2d7dac95299d3ae9bba49ffe744808441"},
	} {
		mac, err := request.mac(secret, entry.signature)
		if err != nil || hex.EncodeToString(mac) != entry.expected {
			t.Fatalf("Linux Host MAC vector changed: %x %v", mac, err)
		}
	}
}

func TestFriendDecisionHostV6UsesSeparateSignedAndMACDomains(t *testing.T) {
	var secret [32]byte
	secret[0] = 7
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
		CutoverDigest: strings.Repeat("e", 64), RelayID: binding.RelayID, GenerationID: binding.Generation}
	head := relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	public := private.Public().(ed25519.PublicKey)
	now := time.UnixMilli(1_800_000_000_000)
	requester, requestID, digest, clientNonce := strings.Repeat("2", 64), strings.Repeat("3", 64),
		strings.Repeat("4", 64), strings.Repeat("5", 64)
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string                         `json:"operation"`
			Request   relayFriendDecisionHostRequest `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != "friend-decision-observe-v6" ||
			envelope.Request.Version != 2 {
			t.Fatal("v6 Host operation downgraded")
		}
		request := envelope.Request
		artifact := relayFriendDecisionHostAttestation{Schema: 2, Scope: scope, Head: head,
			Decision: friendDecisionVerifyHead{RequesterID: requester, RequestID: requestID,
				FriendRequestDigest: digest, RecipientID: strings.Repeat("6", 64),
				CurrentDeviceID: strings.Repeat("7", 64), Epoch: 1,
				HeadDigest: strings.Repeat("8", 64), Phase: "ACTIVE"},
			ClientNonce: clientNonce, ExpiresAtMS: request.ExpiresAtMS,
			IssuerKeyID: publicKeyID(public)}
		frame, err := artifact.frame()
		if err != nil {
			t.Fatal(err)
		}
		artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
		mac, err := request.mac(secret, artifact.Signature)
		if err != nil {
			t.Fatal(err)
		}
		response := relayFriendDecisionHostResponse{Version: 2, Nonce: request.Nonce,
			Attestation: artifact, MAC: hex.EncodeToString(mac)}
		if !request.verifyResponse(secret, public, response, now.UnixMilli()) {
			t.Fatal("v6 proof refused")
		}
		response.Attestation.Schema = 1
		if request.verifyResponse(secret, public, response, now.UnixMilli()) {
			t.Fatal("v5 artifact accepted by v6")
		}
		response.Attestation = artifact
		return json.Marshal(response)
	}
	if _, err := queryFriendDecisionHostObserveProtocol(t.Context(), binding, scope, head,
		requester, requestID, digest, clientNonce, secret, public,
		func() time.Time { return now }, exchange, 6); err != nil {
		t.Fatal(err)
	}
}
