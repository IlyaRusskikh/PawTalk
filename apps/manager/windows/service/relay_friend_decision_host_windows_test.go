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

func TestWindowsFriendDecisionObserveDispatchIncludesV8(t *testing.T) {
	for _, operation := range []string{"friend-decision-observe", "friend-decision-observe-v6",
		"friend-decision-observe-v7", "friend-decision-observe-v8"} {
		raw := []byte(`{"operation":"` + operation + `","request":{}}`)
		if !windowsFriendDecisionObserveOperation(raw) {
			t.Fatalf("Host operation %q was not dispatched", operation)
		}
	}
	for _, raw := range [][]byte{
		[]byte(`{"operation":"friend-decision-observe-v8-extra","request":{}}`),
		[]byte(`{"operation":"friend-decision-observe-v7-extra","request":{}}`),
		[]byte(`{"request":{},"operation":"friend-decision-observe-v7"}`),
	} {
		if windowsFriendDecisionObserveOperation(raw) {
			t.Fatalf("foreign Host operation was dispatched: %s", raw)
		}
	}
}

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

func TestWindowsFriendDecisionV7CrossPlatformFrameVector(t *testing.T) {
	var secret [32]byte
	for index := range secret {
		secret[index] = byte(index + 1)
	}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-012345abcdef", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	request := windowsFriendDecisionObserveRequest{Version: 3, Binding: binding,
		Scope: windowsCommunityDisclosureScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
			CutoverDigest: strings.Repeat("e", 64), RelayID: binding.RelayID, GenerationID: binding.Generation},
		Head: windowsRelayAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)},
		Lineage: &windowsFriendDecisionLineage{
			PredecessorHead: windowsRelayAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)},
			TransitionHead:  windowsRelayAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
			ApprovalDigest:  strings.Repeat("6", 64)},
		RequesterID: strings.Repeat("7", 64), RequestID: strings.Repeat("8", 64),
		FriendRequestDigest: strings.Repeat("9", 64), ClientNonce: strings.Repeat("0", 64),
		Nonce: strings.Repeat("a", 64), IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000005000}
	requestDomain, _, _, known := windowsFriendDecisionHostDomains(3)
	if !known {
		t.Fatal("v7 proof domain missing")
	}
	proof, err := windowsRelayHostFrameMAC(secret, requestDomain, request.fields())
	if err != nil || hex.EncodeToString(proof) != "28f7fd970f82c190434a8c4fc9e8e4a41d97b11c0e5cb71ebbafd95c7b4e6a23" {
		t.Fatalf("v7 request MAC vector mismatch: %x, %v", proof, err)
	}
	request.MAC = hex.EncodeToString(proof)
	raw, _ := json.Marshal(windowsFriendDecisionObserveEnvelope{Operation: "friend-decision-observe-v7", Request: request})
	if _, err := decodeWindowsFriendDecisionObserve(raw, binding, secret, time.UnixMilli(request.IssuedAtMS)); err != nil {
		t.Fatal("v7 request rejected", err)
	}
	decision := windowsFriendDecisionHead{RequesterID: request.RequesterID, RequestID: request.RequestID,
		FriendRequestDigest: request.FriendRequestDigest, RecipientID: strings.Repeat("0", 64),
		CurrentDeviceID: strings.Repeat("a", 64), Epoch: 2, HeadDigest: strings.Repeat("b", 64), Phase: "ACTIVE"}
	artifact := windowsFriendDecisionAttestation{Schema: 3, Scope: request.Scope, Head: request.Head,
		Lineage: request.Lineage, Decision: decision, ClientNonce: request.ClientNonce,
		ExpiresAtMS: request.ExpiresAtMS, IssuerKeyID: strings.Repeat("c", 64), Signature: strings.Repeat("A", 86)}
	frame, err := windowsFriendDecisionAttestationFrame(artifact)
	frameDigest := sha256.Sum256(frame)
	if err != nil || hex.EncodeToString(frameDigest[:]) != "22cf99fb6202772cc78044fa7af3b16c5d2a4f7adb159d2192cff62fa662a8d5" {
		t.Fatalf("v7 attestation frame vector mismatch: %x, %v", frameDigest, err)
	}
	response, err := windowsFriendDecisionObserveResponse(request, artifact, secret)
	var decoded struct {
		MAC string `json:"mac"`
	}
	if err != nil || json.Unmarshal(response, &decoded) != nil ||
		decoded.MAC != "af0d4580ebee1855eedcd8821d8797f880d7bf4bbd8eb81dd5f3d2bcac4e6704" {
		t.Fatalf("v7 response vector mismatch: %q, %v", decoded.MAC, err)
	}
	request.Lineage.ApprovalDigest = strings.Repeat("d", 64)
	changed, _ := json.Marshal(windowsFriendDecisionObserveEnvelope{Operation: "friend-decision-observe-v7", Request: request})
	if _, err := decodeWindowsFriendDecisionObserve(changed, binding, secret, time.UnixMilli(request.IssuedAtMS)); err == nil {
		t.Fatal("accepted changed v7 lineage under old MAC")
	}
}

func TestWindowsFriendDecisionV7SignsHostDerivedLineage(t *testing.T) {
	_, request, secret := testWindowsFriendDecisionObserve(t)
	request.Version = 3
	domain, _, _, _ := windowsFriendDecisionHostDomains(3)
	proof, err := windowsRelayHostFrameMAC(secret, domain, request.fields())
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(proof)
	raw, _ := json.Marshal(windowsFriendDecisionObserveEnvelope{Operation: "friend-decision-observe-v7", Request: request})
	if _, err := decodeWindowsFriendDecisionObserve(raw, request.Binding, secret, time.Now()); err != nil {
		t.Fatalf("lineage-free authenticated request rejected: %v", err)
	}
	hostLineage := &windowsFriendDecisionLineage{
		PredecessorHead: windowsRelayAuthorityHead{Revision: 5, Operation: strings.Repeat("1", 64), Digest: strings.Repeat("2", 64)},
		TransitionHead:  windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("3", 64), Digest: strings.Repeat("4", 64)},
		ApprovalDigest:  strings.Repeat("5", 64)}
	signedRequest := request
	signedRequest.Lineage = hostLineage
	decision := windowsFriendDecisionHead{RequesterID: request.RequesterID, RequestID: request.RequestID,
		FriendRequestDigest: request.FriendRequestDigest, RecipientID: strings.Repeat("d", 64),
		CurrentDeviceID: strings.Repeat("e", 64), Epoch: 1, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"}
	artifact, err := signWindowsFriendDecisionAttestation(signedRequest, decision, bytes.Repeat([]byte{7}, 32), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := windowsFriendDecisionObserveResponse(request, artifact, secret); err != nil {
		t.Fatalf("Host-derived signed lineage rejected: %v", err)
	}
	artifact.Lineage = nil
	if _, err := windowsFriendDecisionObserveResponse(request, artifact, secret); err == nil {
		t.Fatal("unsigned lineage-free v7 response accepted")
	}
}

func TestWindowsFriendDecisionV8RequiresDistinctSignedLineage(t *testing.T) {
	_, request, secret := testWindowsFriendDecisionObserve(t)
	request.Version = 4
	domain, _, _, known := windowsFriendDecisionHostDomains(4)
	if !known {
		t.Fatal("protocol8 Host observation domain missing")
	}
	proof, err := windowsRelayHostFrameMAC(secret, domain, request.fields())
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(proof)
	raw, _ := json.Marshal(windowsFriendDecisionObserveEnvelope{Operation: "friend-decision-observe-v8", Request: request})
	if _, err := decodeWindowsFriendDecisionObserve(raw, request.Binding, secret, time.Now()); err != nil {
		t.Fatalf("protocol8 exact Host request rejected: %v", err)
	}
	wrongOperation, _ := json.Marshal(windowsFriendDecisionObserveEnvelope{Operation: "friend-decision-observe-v7", Request: request})
	if _, err := decodeWindowsFriendDecisionObserve(wrongOperation, request.Binding, secret, time.Now()); err == nil {
		t.Fatal("protocol7 operation accepted a protocol8 request")
	}
	lineage := &windowsFriendDecisionLineage{
		PredecessorHead: windowsRelayAuthorityHead{Revision: 5, Operation: strings.Repeat("1", 64), Digest: strings.Repeat("2", 64)},
		TransitionHead:  windowsRelayAuthorityHead{Revision: 6, Operation: strings.Repeat("3", 64), Digest: strings.Repeat("4", 64)},
		ApprovalDigest:  strings.Repeat("5", 64)}
	signedRequest := request
	signedRequest.Lineage = lineage
	decision := windowsFriendDecisionHead{RequesterID: request.RequesterID, RequestID: request.RequestID,
		FriendRequestDigest: request.FriendRequestDigest, RecipientID: strings.Repeat("d", 64),
		CurrentDeviceID: strings.Repeat("e", 64), Epoch: 1, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"}
	artifact, err := signWindowsFriendDecisionAttestation(signedRequest, decision, bytes.Repeat([]byte{7}, 32), time.Now())
	if err != nil || artifact.Schema != 4 {
		t.Fatal("protocol8 signed proof rejected", err)
	}
	if _, err := windowsFriendDecisionObserveResponse(request, artifact, secret); err != nil {
		t.Fatal("protocol8 Host-derived signed lineage rejected", err)
	}
	artifact.Schema = 3
	if _, err := windowsFriendDecisionObserveResponse(request, artifact, secret); err == nil {
		t.Fatal("protocol7 proof reused for protocol8")
	}
	artifact.Schema = 4
	artifact.Lineage = nil
	if _, err := windowsFriendDecisionObserveResponse(request, artifact, secret); err == nil {
		t.Fatal("lineage-free protocol8 proof accepted")
	}
}

func TestWindowsFriendDecisionV8ServerFrameVector(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	lineage := &windowsFriendDecisionLineage{PredecessorHead: windowsRelayAuthorityHead{
		Revision: 8, Operation: h("2"), Digest: h("3")}, TransitionHead: windowsRelayAuthorityHead{
		Revision: 9, Operation: h("4"), Digest: h("5")}, ApprovalDigest: h("6")}
	artifact := windowsFriendDecisionAttestation{Schema: 4,
		Scope: windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("d", 32),
			CutoverDigest: h("e"), RelayID: h("a"), GenerationID: h("b")},
		Head:    windowsRelayAuthorityHead{Revision: 10, Operation: h("f"), Digest: h("1")},
		Lineage: lineage, Decision: windowsFriendDecisionHead{RequesterID: h("7"), RequestID: h("8"),
			FriendRequestDigest: h("9"), RecipientID: h("a"), CurrentDeviceID: h("b"),
			Epoch: 2, HeadDigest: h("c"), Phase: "ACTIVE"},
		ClientNonce: h("0"), ExpiresAtMS: 1800000005000, IssuerKeyID: h("d")}
	frame, err := windowsFriendDecisionAttestationFrame(artifact)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(frame)
	if hex.EncodeToString(digest[:]) != "2cc78baa269fbdf2e875fc51380c255cc53c78546c49ff981b007cc46e3da676" {
		t.Fatal("protocol8 Windows frame diverged from Server", hex.EncodeToString(digest[:]))
	}
	artifact.Schema = 3
	old, err := windowsFriendDecisionAttestationFrame(artifact)
	if err != nil || bytes.Equal(old, frame) {
		t.Fatal("protocol7 frame was reusable as protocol8")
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
	request.Version = 3
	receipt.Schema = 3
	v7, _ := json.Marshal(receipt)
	v7 = append(v7, '\n')
	if _, err := decodeWindowsFriendDecisionVerifyReceipt(v7, request, nonce); err != nil {
		t.Fatal("v7 worker receipt rejected", err)
	}
	if _, err := decodeWindowsFriendDecisionVerifyReceipt(v6, request, nonce); err == nil {
		t.Fatal("v6 receipt accepted for v7 request")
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

func TestWindowsFriendDecisionWorkerArgumentRejectsUnknownProtocol(t *testing.T) {
	for _, candidate := range []struct {
		version int
		want    string
	}{
		{1, "relay-friend-decision-verify"},
		{2, "relay-friend-decision-verify-v6"},
		{3, "relay-friend-decision-verify-v7"},
		{4, "relay-friend-decision-verify-v8"},
	} {
		got, err := windowsFriendDecisionVerifyWorkerArgument(candidate.version)
		if err != nil || got != candidate.want {
			t.Fatalf("version %d selected %q: %v", candidate.version, got, err)
		}
	}
	for _, version := range []int{-1, 0, 5, 7} {
		if got, err := windowsFriendDecisionVerifyWorkerArgument(version); err == nil || got != "" {
			t.Fatalf("unsupported version %d selected %q: %v", version, got, err)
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
