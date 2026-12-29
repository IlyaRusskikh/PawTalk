package main

import (
	"encoding/base64"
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
