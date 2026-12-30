//go:build windows

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testWindowsDisclosureRequest(t *testing.T, action string, now time.Time) (windowsCommunityDisclosureHostRequest, windowsRelayWorkerBinding, [32]byte, []byte) {
	t.Helper()
	var secret [32]byte
	for i := range secret {
		secret[i] = 0x11
	}
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	binding := windowsRelayWorkerBinding{Project: scope.Project, RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("9", 32)}
	head := &windowsCommunityDisclosureHead{Sequence: 7, OperationID: strings.Repeat("5", 64),
		AuthorityDigest: strings.Repeat("6", 64)}
	request := windowsCommunityDisclosureHostRequest{Schema: 2, Action: action, Scope: scope,
		RuntimeID: binding.RuntimeID, Nonce: strings.Repeat("a", 64), IssuedAtMS: now.UnixMilli(),
		ExpiresAtMS: now.UnixMilli() + 5000}
	if action == "prepare" {
		next := int64(8)
		request.Predecessor, request.NextSequence, request.OperationID = head, &next, strings.Repeat("7", 64)
	} else {
		request.Head = head
		if action == "beginMigration" {
			request.OperationID = strings.Repeat("7", 64)
		}
	}
	mac, err := request.mac(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(windowsCommunityDisclosureHostEnvelope{Operation: "community-disclosure", Request: request})
	if err != nil {
		t.Fatal(err)
	}
	return request, binding, secret, wire
}

func TestWindowsCommunityDisclosureMigrationWireIsSeparateAndAuthenticated(t *testing.T) {
	now := time.Now()
	request, binding, secret, wire := testWindowsDisclosureRequest(t, "beginMigration", now)
	if _, err := decodeWindowsCommunityDisclosureHostRequest(wire, binding, secret, now); err != nil {
		t.Fatal("migration wire rejected", err)
	}
	request.OperationID = strings.Repeat("8", 64)
	changed, _ := json.Marshal(windowsCommunityDisclosureHostEnvelope{Operation: "community-disclosure", Request: request})
	if _, err := decodeWindowsCommunityDisclosureHostRequest(changed, binding, secret, now); err == nil {
		t.Fatal("changed migration operation accepted")
	}
	request.Action = "beginRuntime"
	changed, _ = json.Marshal(windowsCommunityDisclosureHostEnvelope{Operation: "community-disclosure", Request: request})
	if _, err := decodeWindowsCommunityDisclosureHostRequest(changed, binding, secret, now); err == nil {
		t.Fatal("migration operation accepted as ordinary runtime")
	}
}

func TestWindowsCommunityDisclosureObserveSignsExactHostRequest(t *testing.T) {
	request, binding, secret, _ := testWindowsDisclosureRequest(t, "observe", time.Now())
	request.RequestDigest = strings.Repeat("d", 64)
	request.ProofNonce = strings.Repeat("e", 64)
	mac, err := request.mac(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(windowsCommunityDisclosureHostEnvelope{Operation: "community-disclosure", Request: request})
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	observe := func(_ context.Context, actual windowsCommunityDisclosureHostRequest) (windowsCommunityDisclosureAttestation, error) {
		if !reflect.DeepEqual(actual, request) {
			t.Fatal("signed request changed")
		}
		return windowsCommunityDisclosureSign(actual, seed, time.Now())
	}
	responseWire, err := answerWindowsCommunityDisclosureHost(t.Context(), wire, binding, secret,
		func() bool { return true },
		func(context.Context, windowsCommunityDisclosureHostRequest) error {
			t.Fatal("observe reached transition callback")
			return nil
		}, observe)
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Schema      int                                   `json:"schema"`
		Action      string                                `json:"action"`
		Nonce       string                                `json:"nonce"`
		Attestation windowsCommunityDisclosureAttestation `json:"attestation"`
		MAC         string                                `json:"mac"`
	}
	if json.Unmarshal(responseWire, &response) != nil || response.Schema != 3 ||
		response.Action != "observe" || response.Nonce != request.Nonce ||
		response.Attestation.RequestDigest != request.RequestDigest ||
		response.Attestation.ProofNonce != request.ProofNonce {
		t.Fatalf("Host attestation not bound: %s", responseWire)
	}
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(public)
	frame, err := windowsCommunityDisclosureAttestationFrame(response.Attestation)
	signature, decodeErr := base64.RawURLEncoding.Strict().DecodeString(response.Attestation.Signature)
	if err != nil || decodeErr != nil || response.Attestation.IssuerKeyID != hex.EncodeToString(keyID[:]) ||
		!ed25519.Verify(public, frame, signature) {
		t.Fatal("Host attestation signature invalid")
	}
	expected, err := request.observeResponse(secret, response.Attestation)
	if err != nil || string(expected) != string(responseWire) {
		t.Fatal("Host response MAC not bound to exact signed artifact")
	}
	if _, err := answerWindowsCommunityDisclosureHost(t.Context(), wire, binding, secret,
		func() bool { return false }, func(context.Context, windowsCommunityDisclosureHostRequest) error { return nil }, observe); err == nil {
		t.Fatal("observe accepted without live pinned process")
	}
}

func TestWindowsCommunityDisclosureIssuerMatchesServerFrameVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x71
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(public)
	artifact := windowsCommunityDisclosureAttestation{Schema: 1,
		Scope: windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
			CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)},
		Head: windowsCommunityDisclosureHead{Sequence: 4, OperationID: strings.Repeat("5", 64),
			AuthorityDigest: strings.Repeat("6", 64)},
		RequestDigest: strings.Repeat("7", 64), ProofNonce: strings.Repeat("8", 64),
		ExpiresAtMS: 1700000030000, IssuerKeyID: hex.EncodeToString(keyID[:])}
	frame, err := windowsCommunityDisclosureAttestationFrame(artifact)
	if err != nil {
		t.Fatal(err)
	}
	frameHash := sha256.Sum256(frame)
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	if hex.EncodeToString(frameHash[:]) != "d99c4a9af3ea992029ef6833783d5c50f95fe9cfd48170e7c59acba5555a45b8" ||
		signature != "PdjtAVjBTRtCp_gwDtgsDLZL77gYJPZlinXNjxH0zFr0v3rQIbJE_rDZK__SQoU0dvlLYFXGaUrNSM_jm4WAAA" {
		t.Fatal("Windows Host/Server attestation frame diverged")
	}
}

func TestWindowsCommunityDisclosureHostWireMatchesServerVector(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	request, binding, secret, wire := testWindowsDisclosureRequest(t, "prepare", now)
	const expected = "fdec794e34961c6ee4d6136a24bdcfdbe336f786b967c4fd5994c02db64c33be"
	if request.MAC != expected {
		t.Fatalf("Server/Manager MAC mismatch: %s", request.MAC)
	}
	if decoded, err := decodeWindowsCommunityDisclosureHostRequest(wire, binding, secret, now); err != nil || !reflect.DeepEqual(decoded, request) {
		t.Fatalf("valid request denied: %v", err)
	}
	for name, candidate := range map[string][]byte{
		"foreign scope": []byte(strings.Replace(string(wire), request.Scope.GenerationID, strings.Repeat("8", 64), 1)),
		"duplicate":     []byte(strings.Replace(string(wire), `"nonce":`, `"nonce":"`+request.Nonce+`","nonce":`, 1)),
		"unknown":       []byte(strings.Replace(string(wire), `"mac":`, `"unknown":true,"mac":`, 1)),
		"other MAC":     []byte(strings.Replace(string(wire), request.MAC, strings.Repeat("0", 64), 1)),
	} {
		if _, err := decodeWindowsCommunityDisclosureHostRequest(candidate, binding, secret, now); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := decodeWindowsCommunityDisclosureHostRequest(wire, binding, secret, now.Add(5000*time.Millisecond)); err == nil {
		t.Fatal("expired request accepted")
	}
	called := false
	if _, err := answerWindowsCommunityDisclosureHost(context.Background(), wire, binding, secret,
		func() bool { return true }, func(context.Context, windowsCommunityDisclosureHostRequest) error {
			called = true
			return nil
		}); err == nil || called {
		t.Fatal("expired request reached durable transition")
	}
}

func TestWindowsCommunityDisclosureHostRequiresLiveTransitionAndAuthenticatesReply(t *testing.T) {
	request, binding, secret, wire := testWindowsDisclosureRequest(t, "prepare", time.Now())
	called := 0
	apply := func(_ context.Context, actual windowsCommunityDisclosureHostRequest) error {
		called++
		if !reflect.DeepEqual(actual, request) {
			t.Fatal("Host transition changed the authenticated request")
		}
		return nil
	}
	if _, err := answerWindowsCommunityDisclosureHost(context.Background(), wire, binding, secret,
		func() bool { return false }, apply); err == nil || called != 0 {
		t.Fatal("unverified peer reached Host")
	}
	reply, err := answerWindowsCommunityDisclosureHost(context.Background(), wire, binding, secret,
		func() bool { return true }, apply)
	if err != nil || called != 1 {
		t.Fatalf("verified Host transition: %v calls=%d", err, called)
	}
	var response struct {
		Schema int    `json:"schema"`
		Action string `json:"action"`
		Nonce  string `json:"nonce"`
		MAC    string `json:"mac"`
	}
	expected, _ := request.mac(secret, true)
	if json.Unmarshal(reply, &response) != nil || response.Schema != 2 || response.Action != "prepare" ||
		response.Nonce != request.Nonce || response.MAC != hex.EncodeToString(expected) {
		t.Fatalf("Host response was not bound: %s", reply)
	}
	observe, _, _, observeWire := testWindowsDisclosureRequest(t, "observe", time.Now())
	_ = observe
	if _, err := answerWindowsCommunityDisclosureHost(context.Background(), observeWire, binding, secret,
		func() bool { return true }, apply); err == nil || called != 1 {
		t.Fatal("unsigned public observe reached Host transition")
	}
}
