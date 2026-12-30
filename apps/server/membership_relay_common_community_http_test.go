//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCommonCommunityHTTPRejectsEpisodeAndUnknownFields(t *testing.T) {
	party := map[string]any{"friendsProfileId": strings.Repeat("1", 64), "friendsDeviceId": strings.Repeat("2", 64),
		"friendsRosterHead": strings.Repeat("3", 64), "grantId": "g", "communityProfileId": strings.Repeat("4", 64),
		"communityDeviceId": strings.Repeat("5", 64), "signature": strings.Repeat("a", 86)}
	claim := map[string]any{"serverId": strings.Repeat("6", 32), "cutoverDigest": strings.Repeat("7", 64),
		"relayId": strings.Repeat("8", 64), "generationId": strings.Repeat("9", 64),
		"policyRevision": 1, "policyDigest": strings.Repeat("b", 64), "nonce": strings.Repeat("c", 64),
		"expiresAtMs": 1234, "first": party, "second": party}
	encode := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	request := map[string]any{"op": "proveCommonCommunity", "commonCommunity": claim}
	if got, err := readRelayMailboxHTTPRequest(bytes.NewReader(encode(request))); err != nil || got.op != "proveCommonCommunity" {
		t.Fatalf("exact common Community request rejected: %+v, %v", got, err)
	}
	changed := make(map[string]any, len(claim)+1)
	for key, value := range claim {
		changed[key] = value
	}
	changed["friendshipEpisode"] = strings.Repeat("d", 64)
	if _, err := readRelayMailboxHTTPRequest(bytes.NewReader(encode(map[string]any{
		"op": "proveCommonCommunity", "commonCommunity": changed,
	}))); err == nil {
		t.Fatal("Relay accepted plaintext friendship episode")
	}
	for _, raw := range [][]byte{
		[]byte(`{"op":"proveCommonCommunity","commonCommunity":{},"extra":true}`),
		[]byte(`{"op":"proveCommonCommunity","commonCommunity":{"first":{},"first":{}}}`),
		[]byte(`{"op":"proveCommonCommunity","commonCommunity":null}`),
		[]byte(`{"op":"proveCommonCommunity","commonCommunity":[],"commonCommunity":[]}`),
	} {
		if _, err := readRelayMailboxHTTPRequest(bytes.NewReader(raw)); err == nil {
			t.Fatalf("invalid nested common Community request accepted: %s", raw)
		}
	}
}

func TestCommonCommunityHTTPStockRouteFailsClosedWithoutHostWitness(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	mailbox := relayDeviceMailbox{gate: fixture.gate, authorize: authorizeStoredRelayDirectRoute}
	request := relayCommonCommunityRequest{ServerID: fixture.runtime.serverID}
	var binding [32]byte
	binding[0] = 1
	called := false
	err := mailbox.proveCommonCommunityHTTP(t.Context(), http.NewResponseController(nil), request, binding,
		"invalid", func(any) error { called = true; return nil })
	if !errors.Is(err, errRelayCommonCommunityDenied) || called {
		t.Fatalf("stock route exposed Community without Host freshness: reply=%v, err=%v", called, err)
	}
	mailbox.commonCommunityWitness = func(context.Context) (relayCommunityPolicyFloor, error) {
		return relayCommunityPolicyFloor{}, nil
	}
	mailbox.commonCommunityHostKey = make([]byte, 32)
	err = mailbox.proveCommonCommunityHTTP(t.Context(), http.NewResponseController(nil), request, binding,
		"invalid", func(any) error { called = true; return nil })
	if !errors.Is(err, errRelayCommonCommunityDenied) || called {
		t.Fatal("legacy policy floor alone opened the public proof path")
	}
}

func TestCommonCommunityV3HTTPParsesOnlyExactConsentAndStoredProof(t *testing.T) {
	party := map[string]any{"friendsProfileId": strings.Repeat("1", 64), "friendsDeviceId": strings.Repeat("2", 64),
		"friendsRosterHead": strings.Repeat("3", 64), "grantId": "g", "communityProfileId": strings.Repeat("4", 64),
		"communityDeviceId": strings.Repeat("5", 64), "signature": ""}
	claim := map[string]any{"serverId": strings.Repeat("6", 32), "cutoverDigest": strings.Repeat("7", 64),
		"relayId": strings.Repeat("8", 64), "generationId": strings.Repeat("9", 64),
		"policyRevision": 1, "policyDigest": strings.Repeat("b", 64), "nonce": strings.Repeat("c", 64),
		"expiresAtMs": 1234, "first": party, "second": party}
	encode := func(value any) []byte {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	proof := map[string]any{"version": 3, "request": claim, "firstRevision": 1, "secondRevision": 1}
	if got, err := readRelayMailboxHTTPRequest(bytes.NewReader(encode(map[string]any{
		"op": "proveCommonCommunityV3", "commonCommunity": proof,
	}))); err != nil || got.commonCommunityStored.Version != 3 {
		t.Fatalf("valid v3 envelope rejected: %+v, %v", got, err)
	}
	party["signature"] = strings.Repeat("a", 86)
	if _, err := readRelayMailboxHTTPRequest(bytes.NewReader(encode(map[string]any{
		"op": "proveCommonCommunityV3", "commonCommunity": proof,
	}))); err == nil {
		t.Fatal("stored proof accepted inline Community signature")
	}
	party["signature"] = ""
	proof["friendshipEpisode"] = strings.Repeat("d", 64)
	if _, err := readRelayMailboxHTTPRequest(bytes.NewReader(encode(map[string]any{
		"op": "proveCommonCommunityV3", "commonCommunity": proof,
	}))); err == nil {
		t.Fatal("stored proof exposed friendship episode")
	}
	consent := map[string]any{"version": 1, "serverId": strings.Repeat("6", 32),
		"cutoverDigest": strings.Repeat("7", 64), "relayId": strings.Repeat("8", 64),
		"generationId": strings.Repeat("9", 64), "ownerFriendsProfileId": strings.Repeat("1", 64),
		"peerFriendsProfileId": strings.Repeat("a", 64), "friendsDeviceId": strings.Repeat("2", 64),
		"friendsRosterHead": strings.Repeat("3", 64), "communityProfileId": strings.Repeat("4", 64),
		"communityDeviceId": strings.Repeat("5", 64), "grantId": "g", "purpose": relaySharedCommunityPurpose,
		"state": "active", "revision": 1, "issuedAtMs": 1000, "expiresAtMs": 1200,
		"friendsSignature": strings.Repeat("a", 86), "communitySignature": strings.Repeat("b", 86)}
	if got, err := readRelayMailboxHTTPRequest(bytes.NewReader(encode(map[string]any{
		"op": "recordSharedCommunityConsent", "sharedCommunityConsent": consent,
	}))); err != nil || got.sharedCommunityConsent.State != "active" {
		t.Fatalf("valid consent envelope rejected: %+v, %v", got, err)
	}
	consent["friendshipEpisode"] = strings.Repeat("d", 64)
	if _, err := readRelayMailboxHTTPRequest(bytes.NewReader(encode(map[string]any{
		"op": "recordSharedCommunityConsent", "sharedCommunityConsent": consent,
	}))); err == nil {
		t.Fatal("consent exposed friendship episode")
	}
}

func TestCommonCommunityV3HTTPStockRouteStaysClosedWithoutHostIssuer(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	mailbox := relayDeviceMailbox{gate: fixture.gate, authorize: authorizeStoredRelayDirectRoute}
	var binding [32]byte
	binding[0] = 1
	called := false
	reply := func(any) error { called = true; return nil }
	if err := mailbox.proveCommonCommunityStoredHTTP(t.Context(), http.NewResponseController(nil),
		relayCommonCommunityStoredRequest{}, binding, "invalid", reply); !errors.Is(err, errRelayCommonCommunityDenied) || called {
		t.Fatalf("stored proof opened without Host: err=%v reply=%v", err, called)
	}
	if err := mailbox.recordSharedCommunityConsentHTTP(t.Context(), http.NewResponseController(nil),
		relaySharedCommunityConsentAction{}, binding, "invalid", reply); !errors.Is(err, errRelayCommonCommunityDenied) || called {
		t.Fatalf("consent writer opened without Host: err=%v reply=%v", err, called)
	}
}

func TestSharedCommunityConsentReadBindsOwnerResultAndHost(t *testing.T) {
	now := time.UnixMilli(1_700_000_000_000)
	query := relaySharedCommunityConsentQuery{Version: 1, ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64),
		GenerationID: strings.Repeat("4", 64), OwnerFriendsProfileID: strings.Repeat("5", 64),
		PeerFriendsProfileID: strings.Repeat("6", 64), CommunityProfileID: strings.Repeat("7", 64),
		Purpose: relaySharedCommunityPurpose, FriendsDeviceID: strings.Repeat("8", 64),
		FriendsRosterHead: strings.Repeat("9", 64), Nonce: strings.Repeat("a", 64),
		ExpiresAtMS: now.Add(4 * time.Second).UnixMilli()}
	wire, err := json.Marshal(map[string]any{"op": "readSharedCommunityConsent", "sharedCommunityConsent": query})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := readRelayMailboxHTTPRequest(bytes.NewReader(wire))
	if err != nil || parsed.sharedCommunityConsentQuery != query {
		t.Fatalf("exact owner read rejected: %v", err)
	}
	for _, invalid := range [][]byte{
		[]byte(`{"op":"readSharedCommunityConsent","sharedCommunityConsent":{"version":1,"friendshipEpisode":"hidden"}}`),
		[]byte(`{"op":"readSharedCommunityConsent","sharedCommunityConsent":{"nonce":"a","nonce":"b"}}`),
		[]byte(`{"op":"readSharedCommunityConsent","sharedCommunityConsent":null}`),
	} {
		if _, err := readRelayMailboxHTTPRequest(bytes.NewReader(invalid)); err == nil {
			t.Fatalf("invalid read envelope accepted: %s", invalid)
		}
	}
	queryDigest, err := query.digest(now)
	if err != nil {
		t.Fatal(err)
	}
	if queryDigest != "779a5fec4fdb533bd0c6123663fae92c7132b366392be6c6874626b24b40ced8" {
		t.Fatal("owner query digest differs from the length-prefixed Node vector")
	}
	present := relaySharedCommunityConsentReadReply{Found: true, Revision: 2,
		State: "revoked", ActionDigest: strings.Repeat("b", 64)}
	presentDigest, err := present.digest(queryDigest)
	if err != nil {
		t.Fatal(err)
	}
	if presentDigest != "a63dc34da49191a137eae7ca40f1593cc76eba2fd829048c4552d733ca3cd9d5" {
		t.Fatal("revoked row commitment differs from the length-prefixed Node vector")
	}
	changed := present
	changed.State = "active"
	changedDigest, err := changed.digest(queryDigest)
	if err != nil || changedDigest == presentDigest {
		t.Fatal("Host commitment did not bind the exact consent state")
	}
	absentDigest, err := (relaySharedCommunityConsentReadReply{}).digest(queryDigest)
	if err != nil || absentDigest == presentDigest {
		t.Fatal("Host commitment did not distinguish an absent row")
	}
	if absentDigest != "5a0f0bcba0469ab07cd33a7d278175a7986dd7b7ce8caceba306bef1161e5d9f" {
		t.Fatal("absent row commitment differs from the length-prefixed Node vector")
	}
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: query.ServerID,
		CutoverDigest: query.CutoverDigest, RelayID: query.RelayID, GenerationID: query.GenerationID}
	head := relayCommunityAuthorityHead{Sequence: 4, OperationID: strings.Repeat("c", 64),
		AuthorityDigest: strings.Repeat("d", 64)}
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	artifact := relayCommunityClientAttestation{Schema: 1, Scope: scope, Head: head,
		RequestDigest: presentDigest, ProofNonce: query.Nonce, ExpiresAtMS: query.ExpiresAtMS,
		IssuerKeyID: publicKeyID(public)}
	frame, err := artifact.frame()
	if err != nil {
		t.Fatal(err)
	}
	artifact.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, frame))
	if !artifact.bindsConsentRead(scope, head, presentDigest, query, now) || !artifact.verifySignature(public) ||
		artifact.bindsConsentRead(scope, head, changedDigest, query, now) ||
		artifact.bindsConsentRead(scope, head, presentDigest, query, now.Add(5*time.Second)) {
		t.Fatal("Host attestation accepted a different, expired or unverified read")
	}
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	mailbox := relayDeviceMailbox{gate: fixture.gate, authorize: authorizeStoredRelayDirectRoute}
	var binding [32]byte
	binding[0] = 1
	called := false
	if err := mailbox.readSharedCommunityConsentHTTP(t.Context(), http.NewResponseController(nil),
		query, binding, "invalid", func(any) error { called = true; return nil }); !errors.Is(err, errRelayCommonCommunityDenied) || called {
		t.Fatal("stock read exposed a consent without a pinned Host issuer")
	}
}
