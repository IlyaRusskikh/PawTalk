//go:build windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testWindowsFriendDecisionObserve(t *testing.T) ([]byte, windowsFriendDecisionObserveRequest, [32]byte) {
	t.Helper()
	secret := [32]byte{1, 2, 3}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-aaaaaaaaaaaa", RelayID: strings.Repeat("1", 64),
		Generation: strings.Repeat("2", 64), RuntimeID: strings.Repeat("3", 32)}
	now := time.Now().UnixMilli()
	request := windowsFriendDecisionObserveRequest{Version: 1, Binding: binding,
		Scope: windowsCommunityDisclosureScope{Project: binding.Project, ServerID: strings.Repeat("4", 32),
			CutoverDigest: strings.Repeat("5", 64), RelayID: binding.RelayID, GenerationID: binding.Generation},
		Head:        windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)},
		RequesterID: strings.Repeat("8", 64), RequestID: strings.Repeat("9", 64),
		FriendRequestDigest: strings.Repeat("a", 64), ClientNonce: strings.Repeat("b", 64),
		Nonce: strings.Repeat("c", 64), IssuedAtMS: now, ExpiresAtMS: now + 4900}
	proof, err := windowsRelayHostFrameMAC(secret, windowsFriendDecisionRequestDomain, request.fields())
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(proof)
	raw, err := json.Marshal(windowsFriendDecisionObserveEnvelope{Operation: "friend-decision-observe", Request: request})
	if err != nil {
		t.Fatal(err)
	}
	return raw, request, secret
}

func TestWindowsFriendDecisionObserveAuthenticatesExactScopeAndNonce(t *testing.T) {
	raw, request, secret := testWindowsFriendDecisionObserve(t)
	if _, err := decodeWindowsFriendDecisionObserve(raw, request.Binding, secret, time.Now()); err != nil {
		t.Fatalf("exact live request rejected: %v", err)
	}
	for name, changed := range map[string][]byte{
		"foreign scope":   bytes.Replace(raw, []byte(request.Scope.ServerID), []byte(strings.Repeat("f", 32)), 1),
		"foreign nonce":   bytes.Replace(raw, []byte(request.ClientNonce), []byte(strings.Repeat("f", 64)), 1),
		"duplicate field": bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"extra field":     bytes.Replace(raw, []byte(`"operation":`), []byte(`"extra":1,"operation":`), 1),
	} {
		if _, err := decodeWindowsFriendDecisionObserve(changed, request.Binding, secret, time.Now()); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := decodeWindowsFriendDecisionObserve(raw, request.Binding, secret,
		time.UnixMilli(request.ExpiresAtMS)); err == nil {
		t.Fatal("expired Host observation accepted")
	}
}

func TestWindowsFriendDecisionV6UsesSeparateHostAndSignatureDomains(t *testing.T) {
	_, request, secret := testWindowsFriendDecisionObserve(t)
	request.Version = 2
	requestDomain, responseDomain, signatureDomain, ok := windowsFriendDecisionHostDomains(2)
	if !ok || requestDomain == windowsFriendDecisionRequestDomain || responseDomain == windowsFriendDecisionResponseDomain || signatureDomain == windowsFriendDecisionAttestationDomain {
		t.Fatal("v6 reused v5 proof purpose")
	}
	proof, err := windowsRelayHostFrameMAC(secret, requestDomain, request.fields())
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(proof)
	raw, _ := json.Marshal(windowsFriendDecisionObserveEnvelope{Operation: "friend-decision-observe-v6", Request: request})
	if _, err := decodeWindowsFriendDecisionObserve(raw, request.Binding, secret, time.Now()); err != nil {
		t.Fatal(err)
	}
	wrong := bytes.Replace(raw, []byte("friend-decision-observe-v6"), []byte("friend-decision-observe"), 1)
	if _, err := decodeWindowsFriendDecisionObserve(wrong, request.Binding, secret, time.Now()); err == nil {
		t.Fatal("v5 operation accepted v6 request")
	}
	decision := windowsFriendDecisionHead{RequesterID: request.RequesterID, RequestID: request.RequestID,
		FriendRequestDigest: request.FriendRequestDigest, RecipientID: strings.Repeat("d", 64),
		CurrentDeviceID: strings.Repeat("e", 64), Epoch: 1, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"}
	seed := bytes.Repeat([]byte{7}, 32)
	artifact, err := signWindowsFriendDecisionAttestation(request, decision, seed, time.Now())
	if err != nil || artifact.Schema != 2 {
		t.Fatal("v6 attestation denied", err)
	}
	frame, err := windowsFriendDecisionAttestationFrame(artifact)
	signature, _ := base64.RawURLEncoding.DecodeString(artifact.Signature)
	if err != nil || !ed25519.Verify(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), frame, signature) {
		t.Fatal("v6 attestation signature invalid")
	}
	response, err := windowsFriendDecisionObserveResponse(request, artifact, secret)
	if err != nil || !bytes.Contains(response, []byte(`"version":2`)) {
		t.Fatal("v6 response invalid", err)
	}
}

func TestWindowsFriendDecisionAttestationMatchesClientFrame(t *testing.T) {
	_, request, secret := testWindowsFriendDecisionObserve(t)
	decision := windowsFriendDecisionHead{RequesterID: request.RequesterID,
		RequestID: request.RequestID, FriendRequestDigest: request.FriendRequestDigest,
		RecipientID: strings.Repeat("d", 64), CurrentDeviceID: strings.Repeat("e", 64),
		Epoch: 1, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"}
	seed := bytes.Repeat([]byte{7}, 32)
	artifact, err := signWindowsFriendDecisionAttestation(request, decision, seed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	frame, err := windowsFriendDecisionAttestationFrame(artifact)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(artifact.Signature)
	if err != nil || !ed25519.Verify(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), frame, signature) {
		t.Fatal("attestation signature is not Ed25519 over exact frame")
	}
	keyID := sha256.Sum256(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if artifact.IssuerKeyID != hex.EncodeToString(keyID[:]) {
		t.Fatal("issuer pin differs from V38 key identifier")
	}
	response, err := windowsFriendDecisionObserveResponse(request, artifact, secret)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Version     int                              `json:"version"`
		Nonce       string                           `json:"nonce"`
		Attestation windowsFriendDecisionAttestation `json:"attestation"`
		MAC         string                           `json:"mac"`
	}
	if json.Unmarshal(response, &envelope) != nil || envelope.Version != 1 || envelope.Nonce != request.Nonce {
		t.Fatal("Host response lost request nonce")
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsFriendDecisionResponseDomain,
		append(request.fields(), artifact.Signature))
	if err != nil || envelope.MAC != hex.EncodeToString(want) {
		t.Fatal("Host response MAC does not match Server contract")
	}
	decision.Phase = "CLOSED"
	decision.ClosedAtMS = 0
	if _, err := signWindowsFriendDecisionAttestation(request, decision, seed, time.Now()); err == nil {
		t.Fatal("invalid closed decision signed")
	}
}

func TestWindowsFriendDecisionWorkerReceiptRejectsWrongHeadAndRow(t *testing.T) {
	_, request, _ := testWindowsFriendDecisionObserve(t)
	decision := windowsFriendDecisionHead{RequesterID: request.RequesterID,
		RequestID: request.RequestID, FriendRequestDigest: request.FriendRequestDigest,
		RecipientID: strings.Repeat("d", 64), CurrentDeviceID: strings.Repeat("e", 64),
		Epoch: 1, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"}
	nonce := strings.Repeat("1", 64)
	receipt := windowsFriendDecisionVerifyReceipt{Schema: 1, Nonce: nonce,
		ClientNonce: request.ClientNonce, Head: request.Head, Decision: decision}
	raw, _ := json.Marshal(receipt)
	raw = append(raw, '\n')
	if _, err := decodeWindowsFriendDecisionVerifyReceipt(raw, request, nonce); err != nil {
		t.Fatal(err)
	}
	request.Version = 2
	receipt.Schema = 2
	v6, _ := json.Marshal(receipt)
	v6 = append(v6, '\n')
	if _, err := decodeWindowsFriendDecisionVerifyReceipt(v6, request, nonce); err != nil {
		t.Fatal("v6 worker receipt rejected", err)
	}
	if _, err := decodeWindowsFriendDecisionVerifyReceipt(raw, request, nonce); err == nil {
		t.Fatal("v5 receipt accepted for v6 request")
	}
	request.Version = 1
	for name, changed := range map[string][]byte{
		"old head":        bytes.Replace(raw, []byte(request.Head.Digest), []byte(strings.Repeat("0", 64)), 1),
		"wrong row":       bytes.Replace(raw, []byte(request.RequestID), []byte(strings.Repeat("0", 64)), 1),
		"wrong nonce":     bytes.Replace(raw, []byte(nonce), []byte(strings.Repeat("0", 64)), 1),
		"extra row field": bytes.Replace(raw, []byte(`"decision":{`), []byte(`"decision":{"extra":1,`), 1),
	} {
		if _, err := decodeWindowsFriendDecisionVerifyReceipt(changed, request, nonce); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestWindowsFriendDecisionHostRejectsPostWorkerAuthorityChange(t *testing.T) {
	before := windowsRelayFloorSnapshot{raw: []byte(`{"floor":"current"}`),
		records: []windowsRelayFloorLineageRecord{{Sequence: 4, MAC: strings.Repeat("a", 64)}},
		state:   windowsRelayFloorClean}
	policy := []byte(`{"policy":"current"}`)
	if !windowsFriendDecisionHostSnapshotsUnchanged(before, before, policy, policy) {
		t.Fatal("unchanged authority rejected")
	}
	changed := before
	changed.raw = []byte(`{"floor":"old"}`)
	if windowsFriendDecisionHostSnapshotsUnchanged(before, changed, policy, policy) {
		t.Fatal("changed F accepted after worker")
	}
	changed = before
	changed.records = []windowsRelayFloorLineageRecord{{Sequence: 5, MAC: strings.Repeat("b", 64)}}
	if windowsFriendDecisionHostSnapshotsUnchanged(before, changed, policy, policy) {
		t.Fatal("changed Host lineage accepted after worker")
	}
	if windowsFriendDecisionHostSnapshotsUnchanged(before, before, policy, []byte(`{"policy":"old"}`)) {
		t.Fatal("changed deny anchor accepted after worker")
	}
	changed = before
	changed.state = windowsRelayFloorIntentAfter
	if windowsFriendDecisionHostSnapshotsUnchanged(before, changed, policy, policy) {
		t.Fatal("pending Host operation accepted after worker")
	}
}
