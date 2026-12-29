//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCommunityDisclosureHostObserveResponseV2VectorAndDeny(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 4, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	request := relayCommunityHostRequest{Schema: 2, Action: "observe", Scope: scope, RuntimeID: strings.Repeat("6", 32),
		Nonce: strings.Repeat("b", 64), Head: &head, RequestDigest: strings.Repeat("7", 64), ProofNonce: strings.Repeat("8", 64),
		IssuedAtMS: 1_700_000_029_000, ExpiresAtMS: 1_700_000_030_000}
	mac, err := request.observeResponseMACWithDigest(secret, strings.Repeat("9", 64))
	if err != nil || hex.EncodeToString(mac) != "aa5afa5c4421d6d0fdcccc95f02a51e57aefa4c167596e2e9a415d78477889da" {
		t.Fatalf("Python Host response-v2 vector mismatch: %x %v", mac, err)
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x71
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	artifact := relayCommunityClientAttestation{Schema: 1, Scope: scope, Head: head,
		RequestDigest: request.RequestDigest, ProofNonce: request.ProofNonce,
		ExpiresAtMS: request.ExpiresAtMS, IssuerKeyID: publicKeyID(public)}
	frame, err := artifact.frame()
	if err != nil {
		t.Fatal(err)
	}
	artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	responseMAC, err := request.observeResponseMAC(secret, artifact)
	if err != nil {
		t.Fatal(err)
	}
	response := relayCommunityHostResponse{Schema: 3, Action: "observe", Nonce: request.Nonce,
		Attestation: &artifact, MAC: hex.EncodeToString(responseMAC)}
	wire, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeRelayCommunityHostResponse(wire)
	if err != nil || !request.verifyObserveResponse(secret, public, decoded, request.IssuedAtMS+1) {
		t.Fatalf("valid signed Host response denied: %v", err)
	}
	for name, mutate := range map[string]func(*relayCommunityHostResponse){
		"response nonce": func(r *relayCommunityHostResponse) { r.Nonce = strings.Repeat("a", 64) },
		"old schema":     func(r *relayCommunityHostResponse) { r.Schema = 2 },
		"changed artifact": func(r *relayCommunityHostResponse) {
			changed := *r.Attestation
			changed.Head.Sequence++
			r.Attestation = &changed
		},
		"changed signature": func(r *relayCommunityHostResponse) {
			changed := *r.Attestation
			changed.Signature = strings.Repeat("A", 86)
			r.Attestation = &changed
		},
		"changed mac": func(r *relayCommunityHostResponse) { r.MAC = strings.Repeat("a", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := response
			mutate(&changed)
			if request.verifyObserveResponse(secret, public, changed, request.IssuedAtMS+1) {
				t.Fatal("changed Host reply accepted")
			}
		})
	}
	if request.verifyObserveResponse(secret, public, response, request.ExpiresAtMS) {
		t.Fatal("expired Host reply accepted")
	}
	for _, invalid := range [][]byte{
		[]byte(`{"schema":3,"schema":3}`),
		[]byte(strings.Replace(string(wire), `"signature":`, `"extra":1,"signature":`, 1)),
		[]byte(strings.Replace(string(wire), `"attestation":`, `"attestation":null,"attestation":`, 1)),
	} {
		if _, err := decodeRelayCommunityHostResponse(invalid); err == nil {
			t.Fatal("malformed response accepted")
		}
	}
}

func TestCommunityDisclosureHostObserveClientRequiresExactSignedReply(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 4, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	now := time.UnixMilli(1_700_000_029_000)
	exchange := func(_ context.Context, raw []byte) ([]byte, error) {
		var envelope struct {
			Operation string                    `json:"operation"`
			Request   relayCommunityHostRequest `json:"request"`
		}
		if json.Unmarshal(raw, &envelope) != nil || envelope.Operation != "community-disclosure" {
			t.Fatal("wrong Host envelope")
		}
		request := envelope.Request
		artifact := relayCommunityClientAttestation{Schema: 1, Scope: request.Scope, Head: *request.Head,
			RequestDigest: request.RequestDigest, ProofNonce: request.ProofNonce,
			ExpiresAtMS: request.ExpiresAtMS, IssuerKeyID: publicKeyID(public)}
		frame, err := artifact.frame()
		if err != nil {
			t.Fatal(err)
		}
		artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
		mac, err := request.observeResponseMAC(secret, artifact)
		if err != nil {
			t.Fatal(err)
		}
		return json.Marshal(relayCommunityHostResponse{Schema: 3, Action: "observe", Nonce: request.Nonce,
			Attestation: &artifact, MAC: hex.EncodeToString(mac)})
	}
	args := func(route exchangeCommunityDisclosureHost) (relayCommunityClientAttestation, error) {
		return queryCommunityDisclosureHostObserve(context.Background(), scope, strings.Repeat("9", 32), head,
			strings.Repeat("7", 64), strings.Repeat("8", 64), now.Add(4*time.Second).UnixMilli(),
			secret, public, func() time.Time { return now }, route)
	}
	if artifact, err := args(exchange); err != nil || artifact.Head != head {
		t.Fatalf("exact signed response denied: %+v %v", artifact, err)
	}
	if _, err := args(func(ctx context.Context, raw []byte) ([]byte, error) {
		wire, err := exchange(ctx, raw)
		if err != nil {
			return nil, err
		}
		var response relayCommunityHostResponse
		if json.Unmarshal(wire, &response) != nil {
			t.Fatal("bad fixture")
		}
		response.Schema, response.Attestation = 2, nil
		return json.Marshal(response)
	}); err == nil {
		t.Fatal("unsigned old Host response accepted")
	}
}
