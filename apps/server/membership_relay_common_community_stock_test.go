//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestStockCommonCommunityIssuerNeedsNativeQualification(t *testing.T) {
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	encodedPublic := base64.RawURLEncoding.EncodeToString(public)
	now := time.UnixMilli(1_700_000_029_000)
	var secret [32]byte
	secret[0] = 9
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("a", 32),
		secret: secret, clock: func() time.Time { return now }}
	client.exchange = func(_ context.Context, raw []byte) ([]byte, error) {
		var envelope struct {
			Operation string                    `json:"operation"`
			Request   relayCommunityHostRequest `json:"request"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return nil, err
		}
		request := envelope.Request
		if envelope.Operation != "community-disclosure" || request.Action != "observe" || request.Scope != scope {
			t.Fatal("stock route sent an unbound Host request")
		}
		artifact := relayCommunityClientAttestation{Schema: 1, Scope: scope, Head: *request.Head,
			RequestDigest: request.RequestDigest, ProofNonce: request.ProofNonce,
			ExpiresAtMS: request.ExpiresAtMS, IssuerKeyID: publicKeyID(public)}
		frame, err := artifact.frame()
		if err != nil {
			return nil, err
		}
		artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
		mac, err := request.observeResponseMAC(secret, artifact)
		if err != nil {
			return nil, err
		}
		return json.Marshal(relayCommunityHostResponse{Schema: 3, Action: "observe", Nonce: request.Nonce,
			Attestation: &artifact, MAC: hex.EncodeToString(mac)})
	}
	newHandler := func() *relayMailboxHTTPHandler {
		return &relayMailboxHTTPHandler{mailbox: relayDeviceMailbox{gate: &relayAuthorityGate{
			project: scope.Project, runtime: &relaySessionRuntime{},
			authority: relayAuthorityDatabase{scope: relaypolicy.FriendCodeScope{
				RelayID: scope.RelayID, GenerationID: scope.GenerationID,
			}},
		}}}
	}
	stock := newHandler()
	if err := attachCommonCommunityHostIssuer(stock, client, encodedPublic, false); err != nil {
		t.Fatal(err)
	}
	if stock.mailbox.commonCommunityHostObserve != nil || len(stock.mailbox.commonCommunityHostKey) != 0 {
		t.Fatal("unqualified stock handler exposed Host issuer")
	}
	qualifiedFixture := newHandler()
	if err := attachCommonCommunityHostIssuer(qualifiedFixture, client, encodedPublic, true); err != nil {
		t.Fatal(err)
	}
	if qualifiedFixture.mailbox.commonCommunityHostObserve == nil ||
		!bytes.Equal(qualifiedFixture.mailbox.commonCommunityHostKey, public) {
		t.Fatal("qualified fixture did not pin the Host issuer")
	}
	head := relayCommunityAuthorityHead{Sequence: 4, OperationID: strings.Repeat("5", 64),
		AuthorityDigest: strings.Repeat("6", 64)}
	artifact, err := qualifiedFixture.mailbox.commonCommunityHostObserve(t.Context(), head,
		strings.Repeat("7", 64), strings.Repeat("8", 64), now.Add(4*time.Second).UnixMilli())
	if err != nil || !artifact.verifySignature(public) || artifact.Head != head {
		t.Fatalf("qualified fixture failed exact Host exchange: %+v %v", artifact, err)
	}
	guard := &communityDisclosureLedgerGuard{scope: scope, expected: head}
	live := true
	probe := &communityDisclosureGuardProbe{live: func() bool { return live }}
	if !probe.enable(guard, client.runtimeID) {
		t.Fatal("guard probe could not open")
	}
	guarded := newHandler()
	if err := attachCommonCommunityHostIssuer(guarded, client, encodedPublic, true, probe); err != nil {
		t.Fatal(err)
	}
	if _, err := guarded.mailbox.commonCommunityHostObserve(t.Context(), head,
		strings.Repeat("7", 64), strings.Repeat("8", 64), now.Add(4*time.Second).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	live = false
	if _, err := guarded.mailbox.commonCommunityHostObserve(t.Context(), head,
		strings.Repeat("7", 64), strings.Repeat("8", 64), now.Add(4*time.Second).UnixMilli()); err == nil {
		t.Fatal("draining guard still issued Community proof")
	}
	live = true
	probe.disable()
	if _, err := guarded.mailbox.commonCommunityHostObserve(t.Context(), head,
		strings.Repeat("7", 64), strings.Repeat("8", 64), now.Add(4*time.Second).UnixMilli()); err == nil {
		t.Fatal("unregistered guard still issued Community proof")
	}
	for _, candidate := range []struct {
		name   string
		client communityDisclosureHostRuntimeClient
		key    string
	}{
		{"missing exchange", communityDisclosureHostRuntimeClient{scope: scope, secret: secret}, encodedPublic},
		{"wrong project", communityDisclosureHostRuntimeClient{scope: relayCommunityAuthorityScope{Project: "pawtalk-aaaaaaaaaaaa"}, secret: secret, exchange: client.exchange}, encodedPublic},
		{"wrong Relay", communityDisclosureHostRuntimeClient{scope: relayCommunityAuthorityScope{Project: scope.Project, RelayID: strings.Repeat("f", 64), GenerationID: scope.GenerationID}, secret: secret, exchange: client.exchange}, encodedPublic},
		{"wrong generation", communityDisclosureHostRuntimeClient{scope: relayCommunityAuthorityScope{Project: scope.Project, RelayID: scope.RelayID, GenerationID: strings.Repeat("f", 64)}, secret: secret, exchange: client.exchange}, encodedPublic},
		{"invalid pin", client, "invalid"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			handler := newHandler()
			if err := attachCommonCommunityHostIssuer(handler, candidate.client, candidate.key, true); err == nil ||
				handler.mailbox.commonCommunityHostObserve != nil || len(handler.mailbox.commonCommunityHostKey) != 0 {
				t.Fatal("invalid Host issuer activated stock disclosure")
			}
		})
	}
}
