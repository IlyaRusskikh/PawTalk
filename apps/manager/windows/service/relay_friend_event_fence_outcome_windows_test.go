//go:build windows

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestWindowsFriendEventFenceOutcomeRequiresCompleteProtectedRead(t *testing.T) {
	_, _, proof := testWindowsFriendEventFenceRequest(t)
	count := 2
	proof.DecisionHeadDigest = strings.Repeat("a", 64)
	proof.CurrentDecisionHeadDigest = strings.Repeat("b", 64)
	proof.AudienceDigest = strings.Repeat("c", 64)
	proof.Phase = "COMPLETE"
	proof.ReceiptCount = &count
	proof.ReceiptsRoot = strings.Repeat("d", 64)
	proof.EvidenceDigest = strings.Repeat("e", 64)
	seed := []byte(strings.Repeat("q", 32))
	now := time.UnixMilli(proof.IssuedAtMS + 100)
	outcome, err := signWindowsFriendEventFenceOutcome(proof, seed, now)
	if err != nil || outcome.AudienceCount != 2 || outcome.ReceiptCount != 2 || outcome.ClientNonce != proof.Nonce ||
		outcome.EventDigest != proof.EventDigest {
		t.Fatal("exact complete outcome rejected", err)
	}
	frame, err := windowsFriendEventFenceOutcomeFrame(outcome)
	signature, decodeErr := base64.RawURLEncoding.Strict().DecodeString(outcome.Signature)
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if err != nil || decodeErr != nil || !ed25519.Verify(public, frame, signature) {
		t.Fatal("Host outcome signature invalid")
	}
	changed := outcome
	changed.ReceiptsRoot = strings.Repeat("0", 64)
	frame, _ = windowsFriendEventFenceOutcomeFrame(changed)
	if ed25519.Verify(public, frame, signature) {
		t.Fatal("changed receipt set reused Host signature")
	}
	changed = outcome
	changed.AudienceCount = 3
	if _, err := windowsFriendEventFenceOutcomeFrame(changed); err == nil {
		t.Fatal("partial all-holder result accepted")
	}
	proof.Phase = "PENDING"
	if _, err := signWindowsFriendEventFenceOutcome(proof, seed, now); err == nil {
		t.Fatal("partial delivery signed as terminal")
	}
	proof.Phase = "COMPLETE"
	proof.ReceiptCount = nil
	if _, err := signWindowsFriendEventFenceOutcome(proof, seed, now); err == nil {
		t.Fatal("missing application receipt count signed")
	}
}
