package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFriendDecisionHostV7LineageFrameCrossLanguageVector(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("d", 32),
		CutoverDigest: strings.Repeat("e", 64), RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	lineage := &relayFriendDecisionHostLineage{
		PredecessorHead: relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)},
		TransitionHead:  relayHostAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
		ApprovalDigest:  strings.Repeat("6", 64),
	}
	request := relayFriendDecisionHostRequest{Version: 3,
		Binding: relayHostBinding{Project: scope.Project, RelayID: scope.RelayID,
			Generation: scope.GenerationID, RuntimeID: strings.Repeat("c", 32)},
		Scope: scope, Head: relayHostAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)},
		Lineage: lineage, RequesterID: strings.Repeat("7", 64), RequestID: strings.Repeat("8", 64),
		FriendRequestDigest: strings.Repeat("9", 64), ClientNonce: strings.Repeat("0", 64),
		Nonce: strings.Repeat("a", 64), IssuedAtMS: 1_800_000_000_000, ExpiresAtMS: 1_800_000_005_000}
	for _, entry := range []struct{ signature, expected string }{
		{"", "28f7fd970f82c190434a8c4fc9e8e4a41d97b11c0e5cb71ebbafd95c7b4e6a23"},
		{strings.Repeat("A", 86), "af0d4580ebee1855eedcd8821d8797f880d7bf4bbd8eb81dd5f3d2bcac4e6704"},
	} {
		mac, err := request.mac(secret, entry.signature)
		if err != nil || hex.EncodeToString(mac) != entry.expected {
			t.Fatalf("F7 Host MAC vector changed: %x %v", mac, err)
		}
	}
	artifact := relayFriendDecisionHostAttestation{Schema: 3, Scope: scope, Head: request.Head,
		Lineage: lineage, Decision: friendDecisionVerifyHead{RequesterID: request.RequesterID,
			RequestID: request.RequestID, FriendRequestDigest: request.FriendRequestDigest,
			RecipientID: strings.Repeat("0", 64), CurrentDeviceID: strings.Repeat("a", 64),
			Epoch: 2, HeadDigest: strings.Repeat("b", 64), Phase: "ACTIVE"},
		ClientNonce: request.ClientNonce, ExpiresAtMS: request.ExpiresAtMS,
		IssuerKeyID: strings.Repeat("c", 64)}
	frame, err := artifact.frame()
	if err != nil {
		t.Fatal(err)
	}
	frameDigest := sha256.Sum256(frame)
	if hex.EncodeToString(frameDigest[:]) != "22cf99fb6202772cc78044fa7af3b16c5d2a4f7adb159d2192cff62fa662a8d5" {
		t.Fatalf("F7 Host signature frame changed: %x", frameDigest)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	public := private.Public().(ed25519.PublicKey)
	artifact.IssuerKeyID = publicKeyID(public)
	frame, err = artifact.frame()
	if err != nil {
		t.Fatal(err)
	}
	artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	mac, err := request.mac(secret, artifact.Signature)
	if err != nil {
		t.Fatal(err)
	}
	response := relayFriendDecisionHostResponse{Version: 3, Nonce: request.Nonce,
		Attestation: artifact, MAC: hex.EncodeToString(mac)}
	if !request.verifyResponse(secret, public, response, request.IssuedAtMS) {
		t.Fatal("exact F7 proof refused")
	}
	wire, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := decodeFriendDecisionHostResponse(wire); err != nil ||
		!request.verifyResponse(secret, public, parsed, request.IssuedAtMS) {
		t.Fatalf("exact F7 response rejected: %v", err)
	}
	response.Attestation.Lineage = &relayFriendDecisionHostLineage{PredecessorHead: lineage.PredecessorHead,
		TransitionHead: lineage.TransitionHead, ApprovalDigest: strings.Repeat("d", 64)}
	if request.verifyResponse(secret, public, response, request.IssuedAtMS) {
		t.Fatal("wrong approval accepted by F7")
	}
	response.Attestation.Lineage = nil
	if request.verifyResponse(secret, public, response, request.IssuedAtMS) {
		t.Fatal("F6 proof accepted without F7 lineage")
	}
	// The installed Server cannot read the Host's protected migration marker.
	// It sends a v3 request without lineage and verifies the Host-derived,
	// signed lineage in the response.
	request.Lineage = nil
	response.Attestation.Lineage = lineage
	mac, err = request.mac(secret, artifact.Signature)
	if err != nil {
		t.Fatal(err)
	}
	response.MAC = hex.EncodeToString(mac)
	if !request.verifyResponse(secret, public, response, request.IssuedAtMS) {
		t.Fatal("Host-derived F7 lineage refused")
	}
	response.Attestation.Lineage = nil
	if request.verifyResponse(secret, public, response, request.IssuedAtMS) {
		t.Fatal("missing Host-derived lineage accepted")
	}
}

func TestFriendDecisionHostV7QueryAcceptsSignedHostLineage(t *testing.T) {
	secret := [32]byte{1, 2, 3}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	public := private.Public().(ed25519.PublicKey)
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("d", 32),
		CutoverDigest: strings.Repeat("e", 64), RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	binding := relayHostBinding{Project: scope.Project, RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("c", 32)}
	head := relayHostAuthorityHead{Revision: 10, Operation: strings.Repeat("f", 64), Digest: strings.Repeat("1", 64)}
	lineage := &relayFriendDecisionHostLineage{
		PredecessorHead: relayHostAuthorityHead{Revision: 8, Operation: strings.Repeat("2", 64), Digest: strings.Repeat("3", 64)},
		TransitionHead: relayHostAuthorityHead{Revision: 9, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)},
		ApprovalDigest: strings.Repeat("6", 64)}
	now := time.UnixMilli(1_800_000_000_000)
	exchange := func(_ context.Context, raw []byte) ([]byte, error) {
		var envelope struct {
			Operation string                         `json:"operation"`
			Request relayFriendDecisionHostRequest `json:"request"`
		}
		if json.Unmarshal(raw, &envelope) != nil || envelope.Operation != "friend-decision-observe-v7" ||
			envelope.Request.Lineage != nil {
			t.Fatal("Server supplied an unverified Host lineage")
		}
		request := envelope.Request
		artifact := relayFriendDecisionHostAttestation{Schema: 3, Scope: request.Scope, Head: request.Head,
			Lineage: lineage, Decision: friendDecisionVerifyHead{RequesterID: request.RequesterID,
				RequestID: request.RequestID, FriendRequestDigest: request.FriendRequestDigest,
				RecipientID: strings.Repeat("0", 64), CurrentDeviceID: strings.Repeat("a", 64),
				Epoch: 1, HeadDigest: strings.Repeat("b", 64), Phase: "ACTIVE"},
			ClientNonce: request.ClientNonce, ExpiresAtMS: request.ExpiresAtMS, IssuerKeyID: publicKeyID(public)}
		frame, err := artifact.frame()
		if err != nil {
			return nil, err
		}
		artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
		mac, err := request.mac(secret, artifact.Signature)
		if err != nil {
			return nil, err
		}
		return json.Marshal(relayFriendDecisionHostResponse{Version: 3, Nonce: request.Nonce,
			Attestation: artifact, MAC: hex.EncodeToString(mac)})
	}
	proof, err := queryFriendDecisionHostObserveProtocol(t.Context(), binding, scope, head,
		strings.Repeat("7", 64), strings.Repeat("8", 64), strings.Repeat("9", 64),
		strings.Repeat("0", 64), secret, public, func() time.Time { return now }, exchange, 7)
	if err != nil || proof.Schema != 3 || proof.Lineage == nil || *proof.Lineage != *lineage {
		t.Fatalf("Host-derived F7 proof unavailable: %+v %v", proof, err)
	}
}
