package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestFriendEventFenceOutcomeRequiresExactHostSignatureAndAllReceipts(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	seed := []byte(strings.Repeat("q", 32))
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	outcome := friendEventFenceOutcome{Schema: 1,
		Scope: relayCommunityAuthorityScope{Project: "pawtalk-aaaaaaaaaaaa", ServerID: strings.Repeat("1", 32),
			CutoverDigest: h("2"), RelayID: h("3"), GenerationID: h("4")},
		Head: relayHostAuthorityHead{Revision: 9, Operation: h("5"), Digest: h("6")},
		Lineage: &relayFriendDecisionHostLineage{
			PredecessorHead: relayHostAuthorityHead{Revision: 7, Operation: h("7"), Digest: h("8")},
			TransitionHead:  relayHostAuthorityHead{Revision: 8, Operation: h("9"), Digest: h("a")},
			ApprovalDigest:  h("b")},
		RequesterID: h("c"), RequestID: h("d"), EventDigest: h("e"),
		DecisionHeadDigest: h("f"), CurrentDecisionHeadDigest: h("1"),
		AudienceDigest: h("2"), AudienceCount: 2, ReceiptCount: 2, ReceiptsRoot: h("3"),
		EvidenceDigest: h("4"), ClientNonce: h("5"),
		IssuedAtMS: 1000, ExpiresAtMS: 2000, IssuerKeyID: publicKeyID(public)}
	frame, err := outcome.frame()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(frame)
	if hex.EncodeToString(digest[:]) != "d8ec1f68b90e6ccbc8c469bd0ee4ad71a80063a2dfdc9b9bd4761faa260940e9" {
		t.Fatal("Windows/Server F7 outcome frame diverged")
	}
	const windowsSignature = "LylSQPjswikbtwXFJQJToxfCBZfXTgomu8f2W8I6IsHS3hWtBOeP5y3-BH2vDb8yCtb400J6P5w44l68RSybBg"
	if base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame)) != windowsSignature {
		t.Fatal("Windows/Server deterministic signer diverged")
	}
	outcome.Signature = windowsSignature
	if !outcome.verify(public, 1500) || outcome.verify(public, 2000) {
		t.Fatal("exact Host outcome rejected or expired outcome accepted")
	}
	wrong := outcome
	wrong.ReceiptCount = 1
	if wrong.verify(public, 1500) {
		t.Fatal("partial receipt set accepted as signed complete result")
	}
	wrong = outcome
	wrong.EventDigest = h("0")
	if wrong.verify(public, 1500) {
		t.Fatal("result replayed for another opaque event")
	}
	wrong = outcome
	wrong.ClientNonce = h("0")
	if wrong.verify(public, 1500) {
		t.Fatal("result replayed for another challenge")
	}
}
