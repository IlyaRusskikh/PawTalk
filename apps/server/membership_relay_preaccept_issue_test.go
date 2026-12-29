package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestOpaqueFriendIssuerBearerAndStockGate(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	bearer := base64.RawURLEncoding.EncodeToString(secret)
	digest, err := opaqueFriendBearerDigest(bearer)
	if err != nil || digest == [32]byte{} {
		t.Fatalf("valid retryable bearer rejected: %v", err)
	}
	for _, value := range []string{"", bearer + "=", strings.Repeat("A", 43),
		base64.RawURLEncoding.EncodeToString(make([]byte, 32))} {
		if _, err := opaqueFriendBearerDigest(value); !errors.Is(err, relaypolicy.ErrOpaqueFriendDenied) {
			t.Fatalf("weak or malformed bearer accepted: %q, %v", value, err)
		}
	}
	if _, err := (relayDeviceMailbox{}).issueOpaqueFriendCapability(t.Context(), [32]byte{},
		"", "", "", "", bearer, time.Now()); !errors.Is(err, relaypolicy.ErrOpaqueFriendDenied) {
		t.Fatalf("stock issuer became available: %v", err)
	}
}

func TestOpaqueFriendHTTPRequiresExactRequestAndQualifiedHost(t *testing.T) {
	bearer := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	request := map[string]any{
		"op": "issueOpaqueFriendCapability", "recipientId": strings.Repeat("a", 64),
		"recipientDeviceId": strings.Repeat("b", 64), "requestId": strings.Repeat("c", 64),
		"opaqueBearer": bearer, "expiresAtMs": time.Now().Add(time.Hour).UnixMilli(),
	}
	parse := func(fields map[string]any) (relayMailboxHTTPRequest, error) {
		t.Helper()
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return readRelayMailboxHTTPRequest(bytes.NewReader(encoded))
	}
	parsed, err := parse(request)
	if err != nil || parsed.opaqueBearer != bearer || parsed.op != "issueOpaqueFriendCapability" {
		t.Fatalf("exact opaque issuer request rejected: %+v, %v", parsed, err)
	}
	for _, extra := range []map[string]any{
		{"kind": "withdraw"}, {"ciphertext": "payload"}, {"recipientDeviceId": nil},
	} {
		copy := make(map[string]any, len(request)+1)
		for key, value := range request {
			copy[key] = value
		}
		for key, value := range extra {
			copy[key] = value
		}
		if _, err := parse(copy); !errors.Is(err, errRelaySessionDenied) {
			t.Fatalf("extra or invalid issuer field accepted: %v", extra)
		}
	}
	called := false
	err = (relayDeviceMailbox{}).issueOpaqueFriendCapabilityHTTP(t.Context(), parsed, [32]byte{1}, "credential",
		func(any) error { called = true; return nil })
	if !errors.Is(err, relaypolicy.ErrOpaqueFriendDenied) || called {
		t.Fatalf("stock issuer opened without qualified v4 Host: %v, %v", err, called)
	}
}
