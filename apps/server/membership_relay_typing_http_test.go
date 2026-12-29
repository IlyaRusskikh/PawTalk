package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func typingHTTPRequest(op string) map[string]any {
	request := map[string]any{"op": op, "conversationId": strings.Repeat("1", 64),
		"senderId": strings.Repeat("2", 64), "senderDeviceId": strings.Repeat("3", 64),
		"receiverId": strings.Repeat("4", 64), "receiverDeviceId": strings.Repeat("5", 64),
		"routeRevision": int64(7)}
	if op == "wait" || op == "pulse" {
		request["challenge"] = strings.Repeat("6", 32)
	}
	if op == "pulse" {
		request["envelopeId"] = strings.Repeat("7", 64)
		request["ciphertext"] = base64.StdEncoding.EncodeToString([]byte{2, 1, 9})
	}
	return request
}

func TestRelayTypingStrictPrivateWire(t *testing.T) {
	for _, body := range []string{
		`{"op":"wait","op":"wait"}`,
		`{"op":"pulse","challenge":null}`,
		`{"op":"challenge","extra":1}`,
	} {
		if _, err := readRelayTypingHTTPRequest(strings.NewReader(body)); err == nil {
			t.Fatalf("accepted ambiguous typing request: %s", body)
		}
	}
	for _, op := range []string{"wait", "challenge", "pulse"} {
		body, err := json.Marshal(typingHTTPRequest(op))
		if err != nil {
			t.Fatal(err)
		}
		if parsed, err := readRelayTypingHTTPRequest(bytes.NewReader(body)); err != nil || parsed.Op != op {
			t.Fatalf("valid %s: %+v %v", op, parsed, err)
		}
	}
	if _, ok := newRelayTypingHTTPHandler(relayDeviceMailbox{}, make(chan struct{}, 1),
		newRelayRequestRate(standardRelayRequestRateLimits(), time.Now), 1).(*relayTypingHTTPHandler); ok {
		t.Fatal("unqualified stock Relay mounted the typing handler")
	}
}

func TestRelayTypingPrivatePinnedTLSOneShot(t *testing.T) {
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	handler := &relayTypingHTTPHandler{scope: scope, lane: relaypolicy.NewTypingLane(1, time.Now),
		shortSlots: make(chan struct{}, 2), waitSlots: make(chan struct{}, 1), typingSlots: make(chan struct{}, 2),
		rate: newRelayRequestRate(standardRelayRequestRateLimits(), time.Now)}
	credential := relaySessionTokenPrefix + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	handler.authorize = func(ctx context.Context, binding [32]byte, token string,
		address relaypolicy.TypingAddress, receiver bool, effect func() error) error {
		if binding == [32]byte{} || token != credential || address.Relay != scope.RelayID ||
			address.Generation != scope.GenerationID || address.RouteRevision != 7 ||
			address.SenderProfile != strings.Repeat("2", 64) ||
			address.ReceiverProfile != strings.Repeat("4", 64) || ctx.Err() != nil {
			return errRelayDirectRouteDenied
		}
		return effect()
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 5 * time.Second
	post := func(request map[string]any, token string) (int, map[string]any, error) {
		body, err := json.Marshal(request)
		if err != nil {
			return 0, nil, err
		}
		httpRequest, err := http.NewRequest(http.MethodPost, server.URL+relayTypingHTTPPath, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		httpRequest.Header.Set("Content-Type", "application/json")
		httpRequest.Header.Set("Authorization", "Bearer "+token)
		response, err := client.Do(httpRequest)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		bytes, err := io.ReadAll(response.Body)
		if err != nil {
			return 0, nil, err
		}
		var value map[string]any
		if err := json.Unmarshal(bytes, &value); err != nil {
			return response.StatusCode, nil, err
		}
		return response.StatusCode, value, nil
	}
	handler.typingSlots <- struct{}{}
	handler.typingSlots <- struct{}{}
	if status, _, err := post(typingHTTPRequest("challenge"), credential); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("typing connection budget did not close: %d %v", status, err)
	}
	<-handler.typingSlots
	<-handler.typingSlots
	if status, _, err := post(typingHTTPRequest("challenge"), credential); err != nil || status != http.StatusForbidden {
		t.Fatalf("challenge without waiter: %d %v", status, err)
	}
	type result struct {
		status int
		body   map[string]any
		err    error
	}
	waitResult := make(chan result, 1)
	go func() {
		status, body, err := post(typingHTTPRequest("wait"), credential)
		waitResult <- result{status, body, err}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		status, body, err := post(typingHTTPRequest("challenge"), credential)
		if err == nil && status == http.StatusOK && body["challenge"] == strings.Repeat("6", 32) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("receiver challenge unavailable: %d %+v %v", status, body, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	wrong := typingHTTPRequest("pulse")
	wrong["challenge"] = strings.Repeat("8", 32)
	if status, _, err := post(wrong, credential); err != nil || status != http.StatusForbidden {
		t.Fatalf("foreign challenge: %d %v", status, err)
	}
	if status, body, err := post(typingHTTPRequest("pulse"), credential); err != nil ||
		status != http.StatusOK || body["accepted"] != true {
		t.Fatalf("one-shot pulse: %d %+v %v", status, body, err)
	}
	select {
	case outcome := <-waitResult:
		if outcome.err != nil || outcome.status != http.StatusOK ||
			outcome.body["envelopeId"] != strings.Repeat("7", 64) ||
			outcome.body["ciphertext"] != base64.StdEncoding.EncodeToString([]byte{2, 1, 9}) {
			t.Fatalf("one-shot wait: %+v", outcome)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("typing waiter did not complete")
	}
	if status, _, err := post(typingHTTPRequest("pulse"), credential); err != nil || status != http.StatusForbidden {
		t.Fatalf("duplicate pulse: %d %v", status, err)
	}
	originalAuthorize := handler.authorize
	var receiverChecks atomic.Int32
	handler.authorize = func(ctx context.Context, binding [32]byte, token string,
		address relaypolicy.TypingAddress, receiver bool, effect func() error) error {
		if receiver && receiverChecks.Add(1) == 2 {
			return errRelayDirectRouteDenied
		}
		return originalAuthorize(ctx, binding, token, address, receiver, effect)
	}
	go func() {
		status, body, err := post(typingHTTPRequest("wait"), credential)
		waitResult <- result{status, body, err}
	}()
	deadline = time.Now().Add(2 * time.Second)
	for {
		status, body, err := post(typingHTTPRequest("challenge"), credential)
		if err == nil && status == http.StatusOK && body["challenge"] == strings.Repeat("6", 32) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("second receiver challenge unavailable: %d %+v %v", status, body, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status, _, err := post(typingHTTPRequest("pulse"), credential); err != nil || status != http.StatusOK {
		t.Fatalf("pulse before receiver recheck: %d %v", status, err)
	}
	select {
	case outcome := <-waitResult:
		if outcome.err != nil || outcome.status != http.StatusForbidden || outcome.body["ciphertext"] != nil {
			t.Fatalf("revoked receiver saw ciphertext: %+v", outcome)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoked waiter did not complete")
	}
	bad := typingHTTPRequest("challenge")
	bad["routeRevision"] = int64(8)
	if status, _, err := post(bad, credential); err != nil || status != http.StatusForbidden {
		t.Fatalf("foreign route revision: %d %v", status, err)
	}
	if status, _, err := post(typingHTTPRequest("challenge"), credential+"x"); err != nil || status != http.StatusForbidden {
		t.Fatalf("foreign credential: %d %v", status, err)
	}
}
