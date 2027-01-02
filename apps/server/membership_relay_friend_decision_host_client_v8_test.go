package main

import (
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

func TestFriendDecisionHostProtocol8CrossLanguageFrame(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	lineage := &relayFriendDecisionHostLineage{PredecessorHead: relayHostAuthorityHead{
		Revision: 8, Operation: h("2"), Digest: h("3")}, TransitionHead: relayHostAuthorityHead{
		Revision: 9, Operation: h("4"), Digest: h("5")}, ApprovalDigest: h("6")}
	artifact := relayFriendDecisionHostAttestation{Schema: 4,
		Scope: relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("d", 32),
			CutoverDigest: h("e"), RelayID: h("a"), GenerationID: h("b")},
		Head:    relayHostAuthorityHead{Revision: 10, Operation: h("f"), Digest: h("1")},
		Lineage: lineage, Decision: friendDecisionVerifyHead{RequesterID: h("7"), RequestID: h("8"),
			FriendRequestDigest: h("9"), RecipientID: h("a"), CurrentDeviceID: h("b"),
			Epoch: 2, HeadDigest: h("c"), Phase: "ACTIVE"},
		ClientNonce: h("0"), ExpiresAtMS: 1800000005000, IssuerKeyID: h("d")}
	frame, err := artifact.frame()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(frame)
	if hex.EncodeToString(digest[:]) != "2cc78baa269fbdf2e875fc51380c255cc53c78546c49ff981b007cc46e3da676" {
		t.Fatal("protocol8 Server frame diverged from Windows Host", hex.EncodeToString(digest[:]))
	}
	artifact.Schema = 3
	old, err := artifact.frame()
	if err != nil || string(old) == string(frame) {
		t.Fatal("protocol7 frame was reusable as protocol8")
	}
}

func TestFriendDecisionHostProtocol8RequiresDistinctSignedLineage(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: h("a"),
		Generation: h("b"), RuntimeID: strings.Repeat("c", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
		CutoverDigest: h("e"), RelayID: binding.RelayID, GenerationID: binding.Generation}
	head := relayHostAuthorityHead{Revision: 10, Operation: h("f"), Digest: h("1")}
	lineage := &relayFriendDecisionHostLineage{PredecessorHead: relayHostAuthorityHead{
		Revision: 8, Operation: h("2"), Digest: h("3")}, TransitionHead: relayHostAuthorityHead{
		Revision: 9, Operation: h("4"), Digest: h("5")}, ApprovalDigest: h("6")}
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("q", 32)))
	public := private.Public().(ed25519.PublicKey)
	now := time.UnixMilli(1800000000000)
	requester, requestID, digest, nonce := h("7"), h("8"), h("9"), h("0")
	decision := friendDecisionVerifyHead{RequesterID: requester, RequestID: requestID,
		FriendRequestDigest: digest, RecipientID: h("a"), CurrentDeviceID: h("b"),
		Epoch: 2, HeadDigest: h("c"), Phase: "ACTIVE"}
	var tamper func(*relayFriendDecisionHostResponse)
	exchange := func(_ context.Context, wire []byte) ([]byte, error) {
		var envelope struct {
			Operation string                         `json:"operation"`
			Request   relayFriendDecisionHostRequest `json:"request"`
		}
		if json.Unmarshal(wire, &envelope) != nil || envelope.Operation != "friend-decision-observe-v8" ||
			envelope.Request.Version != 4 {
			t.Fatal("protocol8 operation was not isolated from earlier Host observations")
		}
		request := envelope.Request
		want, err := request.mac(secret, "")
		if err != nil || request.MAC != hex.EncodeToString(want) {
			t.Fatal("protocol8 Host request MAC changed", err)
		}
		artifact := relayFriendDecisionHostAttestation{Schema: 4, Scope: scope, Head: head,
			Lineage: lineage, Decision: decision, ClientNonce: nonce,
			ExpiresAtMS: request.ExpiresAtMS, IssuerKeyID: publicKeyID(public)}
		frame, err := artifact.frame()
		if err != nil {
			t.Fatal(err)
		}
		artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
		mac, err := request.mac(secret, artifact.Signature)
		if err != nil {
			t.Fatal(err)
		}
		response := relayFriendDecisionHostResponse{Version: 4, Nonce: request.Nonce,
			Attestation: artifact, MAC: hex.EncodeToString(mac)}
		if tamper != nil {
			tamper(&response)
		}
		return json.Marshal(response)
	}
	call := func() (relayFriendDecisionHostAttestation, error) {
		return queryFriendDecisionHostObserveProtocol(t.Context(), binding, scope, head,
			requester, requestID, digest, nonce, secret, public,
			func() time.Time { return now }, exchange, 8)
	}
	if got, err := call(); err != nil || got.Schema != 4 || !friendDecisionLineageEqual(got.Lineage, lineage) {
		t.Fatalf("protocol8 Host observation rejected: %+v %v", got, err)
	}
	for _, entry := range []struct {
		name   string
		change func(*relayFriendDecisionHostResponse)
	}{
		{"old signed schema", func(r *relayFriendDecisionHostResponse) { r.Attestation.Schema = 3 }},
		{"missing lineage", func(r *relayFriendDecisionHostResponse) { r.Attestation.Lineage = nil }},
		{"changed head", func(r *relayFriendDecisionHostResponse) { r.Attestation.Head.Digest = h("0") }},
		{"changed nonce", func(r *relayFriendDecisionHostResponse) { r.Attestation.ClientNonce = h("a") }},
	} {
		t.Run(entry.name, func(t *testing.T) {
			tamper = entry.change
			if _, err := call(); err == nil {
				t.Fatal("changed protocol8 Host attestation accepted")
			}
		})
	}
}
