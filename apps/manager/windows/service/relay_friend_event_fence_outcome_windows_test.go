//go:build windows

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

// The Server pins this same digest in TestFriendEventFenceOutcomeRequiresExactHostSignatureAndAllReceipts.
func TestWindowsFriendEventFenceOutcomeServerFrameVector(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	public := ed25519.NewKeyFromSeed([]byte(strings.Repeat("q", 32))).Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(public)
	outcome := windowsFriendEventFenceOutcome{Schema: 1,
		Scope: windowsCommunityDisclosureScope{Project: "pawtalk-aaaaaaaaaaaa", ServerID: strings.Repeat("1", 32),
			CutoverDigest: h("2"), RelayID: h("3"), GenerationID: h("4")},
		Head: windowsRelayAuthorityHead{Revision: 9, Operation: h("5"), Digest: h("6")},
		Lineage: windowsFriendDecisionLineage{
			PredecessorHead: windowsRelayAuthorityHead{Revision: 7, Operation: h("7"), Digest: h("8")},
			TransitionHead:  windowsRelayAuthorityHead{Revision: 8, Operation: h("9"), Digest: h("a")},
			ApprovalDigest:  h("b")},
		RequesterID: h("c"), RequestID: h("d"), EventDigest: h("e"),
		DecisionHeadDigest: h("f"), CurrentDecisionHeadDigest: h("1"),
		AudienceDigest: h("2"), AudienceCount: 2, ReceiptCount: 2, ReceiptsRoot: h("3"),
		EvidenceDigest: h("4"), ClientNonce: h("5"), IssuedAtMS: 1000,
		ExpiresAtMS: 2000, IssuerKeyID: hex.EncodeToString(keyID[:])}
	frame, err := windowsFriendEventFenceOutcomeFrame(outcome)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(frame)
	if hex.EncodeToString(digest[:]) != "d8ec1f68b90e6ccbc8c469bd0ee4ad71a80063a2dfdc9b9bd4761faa260940e9" {
		t.Fatal("Windows/Server F7 outcome frame diverged")
	}
	count := 2
	proof := windowsFriendEventFenceFrame{Version: 1,
		Binding: windowsRelayWorkerBinding{Project: outcome.Scope.Project,
			RelayID: outcome.Scope.RelayID, Generation: outcome.Scope.GenerationID,
			RuntimeID: strings.Repeat("0", 32)},
		Scope: outcome.Scope, Head: outcome.Head, Lineage: outcome.Lineage,
		RequesterID: outcome.RequesterID, RequestID: outcome.RequestID,
		EventDigest: outcome.EventDigest, Nonce: outcome.ClientNonce,
		IssuedAtMS: outcome.IssuedAtMS, ExpiresAtMS: outcome.ExpiresAtMS,
		DecisionHeadDigest:        outcome.DecisionHeadDigest,
		CurrentDecisionHeadDigest: outcome.CurrentDecisionHeadDigest,
		AudienceDigest:            outcome.AudienceDigest, Phase: "COMPLETE", ReceiptCount: &count,
		ReceiptsRoot: outcome.ReceiptsRoot, EvidenceDigest: outcome.EvidenceDigest}
	signed, err := signWindowsFriendEventFenceOutcome(proof,
		[]byte(strings.Repeat("q", 32)), time.UnixMilli(1000))
	if err != nil || signed.Signature != "LylSQPjswikbtwXFJQJToxfCBZfXTgomu8f2W8I6IsHS3hWtBOeP5y3-BH2vDb8yCtb400J6P5w44l68RSybBg" {
		t.Fatal("Windows signer differs from Server verified fixture", err)
	}
}
