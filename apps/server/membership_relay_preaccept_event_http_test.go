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

func TestOpaqueFriendEventHTTPExactWireAndStockGate(t *testing.T) {
	page, err := json.Marshal(relayPendingOpaqueFriendEvent{SenderID: strings.Repeat("a", 64),
		SenderDeviceID: strings.Repeat("b", 64), RequestID: strings.Repeat("c", 64),
		EventID: strings.Repeat("d", 64), ExpiresAtMS: 123})
	if err != nil || !bytes.Contains(page, []byte(`"requestId":"`+strings.Repeat("c", 64)+`"`)) {
		t.Fatalf("pending preaccept event lost its exact request binding: %s %v", page, err)
	}
	bearer := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	base := map[string]any{
		"op": "submitOpaqueFriendEvent", "recipientId": strings.Repeat("a", 64),
		"recipientDeviceId": strings.Repeat("b", 64), "requestId": strings.Repeat("c", 64),
		"envelopeId": strings.Repeat("d", 64), "opaqueBearer": bearer,
		"expiresAtMs": time.Now().Add(time.Hour).UnixMilli(), "ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque Signal packet")),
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
	if err != nil || request.requestID != base["requestId"] || request.opaqueBearer != bearer {
		t.Fatalf("exact preaccept event rejected: %+v %v", request, err)
	}
	for _, extra := range []map[string]any{
		{"kind": "withdraw"}, {"recipientDeviceId": nil}, {"friendshipEpisode": "secret"},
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
	for _, operation := range []string{"submitOpaqueFriendEvent", "pendingOpaqueFriendEvent", "fetchOpaqueFriendEvent", "ackOpaqueFriendEvent"} {
		called := false
		err := (&relayMailboxHTTPHandler{}).handleOpaqueFriendEventHTTP(t.Context(), nil,
			relayMailboxHTTPRequest{op: operation}, [32]byte{1}, "credential", func(any) error {
				called = true
				return nil
			})
		if !errors.Is(err, relaypolicy.ErrOpaqueFriendDenied) || called {
			t.Fatalf("stock %s opened: err=%v replied=%v", operation, err, called)
		}
	}
}
