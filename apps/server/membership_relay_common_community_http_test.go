//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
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
