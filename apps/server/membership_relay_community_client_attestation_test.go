//go:build linux || windows

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestCommunityDisclosureClientAttestationBindsHostAndExactRequest(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x71
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	head := relayCommunityAuthorityHead{Sequence: 4, OperationID: strings.Repeat("5", 64), AuthorityDigest: strings.Repeat("6", 64)}
	now := time.UnixMilli(1_700_000_000_000)
	proof := relayCommonCommunityProof{RequestDigest: strings.Repeat("7", 64), Nonce: strings.Repeat("8", 64),
		ExpiresAtMS: now.Add(30 * time.Second).UnixMilli()}
	artifact := relayCommunityClientAttestation{Schema: 1, Scope: scope, Head: head,
		RequestDigest: proof.RequestDigest, ProofNonce: proof.Nonce, ExpiresAtMS: proof.ExpiresAtMS,
		IssuerKeyID: publicKeyID(public)}
	frame, err := artifact.frame()
	if err != nil {
		t.Fatal(err)
	}
	artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	frameDigest := sha256.Sum256(frame)
	if hex.EncodeToString(frameDigest[:]) != "d99c4a9af3ea992029ef6833783d5c50f95fe9cfd48170e7c59acba5555a45b8" ||
		artifact.Signature != "PdjtAVjBTRtCp_gwDtgsDLZL77gYJPZlinXNjxH0zFr0v3rQIbJE_rDZK__SQoU0dvlLYFXGaUrNSM_jm4WAAA" {
		t.Fatal("Host attestation cross-language vector changed")
	}
	artifact.ExpiresAtMS = now.Add(4 * time.Second).UnixMilli()
	frame, err = artifact.frame()
	if err != nil {
		t.Fatal(err)
	}
	artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	if !artifact.binds(scope, head, proof, now) || !artifact.verifySignature(public) {
		t.Fatal("exact Host artifact was rejected")
	}
	changed := artifact
	changed.Head.OperationID = strings.Repeat("9", 64)
	if changed.binds(scope, head, proof, now) || changed.verifySignature(public) {
		t.Fatal("different authority head accepted")
	}
	changed = artifact
	changed.RequestDigest = strings.Repeat("a", 64)
	if changed.binds(scope, head, proof, now) || changed.verifySignature(public) {
		t.Fatal("different request accepted")
	}
	changed = artifact
	changed.Scope.GenerationID = strings.Repeat("b", 64)
	if changed.binds(scope, head, proof, now) || changed.verifySignature(public) {
		t.Fatal("different Relay generation accepted")
	}
	changed = artifact
	changed.ExpiresAtMS = now.Add(6 * time.Second).UnixMilli()
	if changed.binds(scope, head, proof, now) || artifact.binds(scope, head, proof, now.Add(time.Minute)) {
		t.Fatal("expired or extended Host artifact accepted")
	}
	foreign := make([]byte, ed25519.SeedSize)
	for i := range foreign {
		foreign[i] = 0x72
	}
	if artifact.verifySignature(ed25519.NewKeyFromSeed(foreign).Public().(ed25519.PublicKey)) {
		t.Fatal("untrusted Host public key accepted")
	}
}
