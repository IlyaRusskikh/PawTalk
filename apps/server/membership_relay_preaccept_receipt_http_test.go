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

func TestOpaqueFriendReceiptHTTPExactWireAndStockGate(t *testing.T) {
	base := map[string]any{
		"op": "submitOpaqueFriendReceipt", "recipientId": strings.Repeat("a", 64),
		"recipientDeviceId": strings.Repeat("b", 64), "requestId": strings.Repeat("c", 64),
		"envelopeId": strings.Repeat("d", 64), "expiresAtMs": time.Now().Add(time.Hour).UnixMilli(),
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque Signal receipt")),
	}
	parse := func(fields map[string]any) (relayMailboxHTTPRequest, error) {
		t.Helper()
		data, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return readRelayMailboxHTTPRequest(bytes.NewReader(data))
	}
	request, err := parse(base)
	if err != nil || request.requestID != base["requestId"] || request.envelopeID != base["envelopeId"] {
		t.Fatalf("exact reverse receipt rejected: %+v %v", request, err)
	}
	for _, extra := range []map[string]any{
		{"kind": "withdraw"}, {"recipientDeviceId": nil}, {"friendshipEpisode": "secret"},
		{"opaqueBearer": "secret"},
	} {
		copy := make(map[string]any, len(base)+1)
		for key, value := range base {
			copy[key] = value
		}
		for key, value := range extra {
			copy[key] = value
		}
		if _, err := parse(copy); !errors.Is(err, errRelaySessionDenied) {
			t.Fatalf("semantic or invalid field accepted: %v", extra)
		}
	}
	for _, operation := range []string{"submitOpaqueFriendReceipt", "pendingOpaqueFriendReceipt",
		"fetchOpaqueFriendReceipt", "ackOpaqueFriendReceipt"} {
		called := false
		err := (&relayMailboxHTTPHandler{}).handleOpaqueFriendReceiptHTTP(t.Context(), nil,
			relayMailboxHTTPRequest{op: operation}, [32]byte{1}, "credential", func(any) error {
				called = true
				return nil
			})
		if !errors.Is(err, relaypolicy.ErrOpaqueFriendDenied) || called {
			t.Fatalf("stock %s opened: err=%v replied=%v", operation, err, called)
		}
	}
}
