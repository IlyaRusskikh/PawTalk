package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFriendEventFenceLiveOutcomeRequiresSignedCompleteResult(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	seed := []byte(strings.Repeat("q", 32))
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	binding := relayHostBinding{Project: "pawtalk-012345abcdef", RelayID: h("a"),
		Generation: h("b"), RuntimeID: strings.Repeat("c", 32)}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: strings.Repeat("d", 32),
		CutoverDigest: h("e"), RelayID: binding.RelayID, GenerationID: binding.Generation}
	head := relayHostAuthorityHead{Revision: 10, Operation: h("f"), Digest: h("1")}
	lineage := &relayFriendDecisionHostLineage{PredecessorHead: relayHostAuthorityHead{
		Revision: 8, Operation: h("2"), Digest: h("3")}, TransitionHead: relayHostAuthorityHead{
		Revision: 9, Operation: h("4"), Digest: h("5")}, ApprovalDigest: h("6")}
	state := friendEventFenceProtectedRead{FrozenHeadDigest: h("a"), CurrentHeadDigest: h("b"),
		AudienceDigest: h("c"), Phase: "COMPLETE", ReceiptCount: 2,
		ReceiptsRoot: h("d"), EvidenceDigest: h("e")}
	for _, scenario := range []struct {
		name        string
		mutate      func(*friendEventFenceOutcome)
		beforeSign  func(*friendEventFenceOutcome)
		missing, ok bool
	}{
		{name: "exact", ok: true},
		{name: "missing-outcome", missing: true},
		{name: "changed-count", mutate: func(o *friendEventFenceOutcome) { o.ReceiptCount = 1 }},
		{name: "changed-event", mutate: func(o *friendEventFenceOutcome) { o.EventDigest = h("0") }},
		{name: "signed-wrong-nonce", beforeSign: func(o *friendEventFenceOutcome) { o.ClientNonce = h("f") }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			reads, exchanges := 0, 0
			read := func() (friendEventFenceProtectedRead, error) { reads++; return state, nil }
			exchange := func(_ context.Context, wire []byte) ([]byte, error) {
				exchanges++
				var outer struct {
					Operation string                    `json:"operation"`
					Request   friendEventFenceLiveFrame `json:"request"`
				}
				if json.Unmarshal(wire, &outer) != nil {
					t.Fatal("invalid request")
				}
				if outer.Request.Nonce != h("0") {
					t.Fatal("Client nonce was not bound to the Host challenge")
				}
				if outer.Operation == friendEventFenceLiveBeginOperation {
					response := friendEventFenceLiveBeginResponse{Version: 1, Nonce: outer.Request.Nonce,
						Challenge: h("2"), ExpiresAtMS: outer.Request.IssuedAtMS + 4000}
					var err error
					response.MAC, err = response.mac(key, outer.Request)
					if err != nil {
						t.Fatal(err)
					}
					return json.Marshal(response)
				}
				response := friendEventFenceLiveFinishResponse{Version: 1, Nonce: outer.Request.Nonce,
					Challenge: outer.Request.Challenge, EvidenceDigest: outer.Request.EvidenceDigest}
				var err error
				response.MAC, err = response.mac(key, outer.Request)
				if err != nil {
					t.Fatal(err)
				}
				if scenario.missing {
					return json.Marshal(response)
				}
				outcome := friendEventFenceOutcome{Schema: 1, Scope: scope, Head: head, Lineage: lineage,
					RequesterID: h("7"), RequestID: h("8"), EventDigest: h("9"),
					DecisionHeadDigest: state.FrozenHeadDigest, CurrentDecisionHeadDigest: state.CurrentHeadDigest,
					AudienceDigest: state.AudienceDigest, AudienceCount: 2, ReceiptCount: 2,
					ReceiptsRoot: state.ReceiptsRoot, EvidenceDigest: state.EvidenceDigest,
					ClientNonce: outer.Request.Nonce, IssuedAtMS: outer.Request.IssuedAtMS,
					ExpiresAtMS: outer.Request.ExpiresAtMS, IssuerKeyID: publicKeyID(public)}
				if scenario.beforeSign != nil {
					scenario.beforeSign(&outcome)
				}
				frame, err := outcome.frame()
				if err != nil {
					t.Fatal(err)
				}
				outcome.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
				if scenario.mutate != nil {
					scenario.mutate(&outcome)
				}
				return json.Marshal(struct {
					Version        int                     `json:"version"`
					Nonce          string                  `json:"nonce"`
					Challenge      string                  `json:"challenge"`
					EvidenceDigest string                  `json:"evidenceDigest"`
					MAC            string                  `json:"mac"`
					Outcome        friendEventFenceOutcome `json:"outcome"`
				}{response.Version, response.Nonce, response.Challenge, response.EvidenceDigest, response.MAC, outcome})
			}
			got, outcome, err := exchangeFriendEventFenceLiveProtectedOutcome(t.Context(), binding, scope, head,
				lineage, h("7"), h("8"), h("9"), h("0"), key, public,
				func() time.Time { return time.UnixMilli(1800000000000) }, read, exchange)
			if (err == nil) != scenario.ok || exchanges != 2 ||
				(scenario.ok && (reads != 3 || got != state || outcome.ReceiptCount != 2)) ||
				(!scenario.ok && (got != (friendEventFenceProtectedRead{}) || outcome != (friendEventFenceOutcome{}))) {
				t.Fatalf("result=%+v outcome=%+v err=%v reads=%d exchanges=%d", got, outcome, err, reads, exchanges)
			}
		})
	}
}
