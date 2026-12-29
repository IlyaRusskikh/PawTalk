//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testWindowsDisclosureRequest(t *testing.T, action string, now time.Time) (windowsCommunityDisclosureHostRequest, windowsRelayWorkerBinding, [32]byte, []byte) {
	t.Helper()
	var secret [32]byte
	for i := range secret {
		secret[i] = 0x11
	}
	scope := windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
		CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)}
	binding := windowsRelayWorkerBinding{Project: scope.Project, RelayID: scope.RelayID,
		Generation: scope.GenerationID, RuntimeID: strings.Repeat("9", 32)}
	head := &windowsCommunityDisclosureHead{Sequence: 7, OperationID: strings.Repeat("5", 64),
		AuthorityDigest: strings.Repeat("6", 64)}
	request := windowsCommunityDisclosureHostRequest{Schema: 2, Action: action, Scope: scope,
		RuntimeID: binding.RuntimeID, Nonce: strings.Repeat("a", 64), IssuedAtMS: now.UnixMilli(),
		ExpiresAtMS: now.UnixMilli() + 5000}
	if action == "prepare" {
		next := int64(8)
		request.Predecessor, request.NextSequence, request.OperationID = head, &next, strings.Repeat("7", 64)
	} else {
		request.Head = head
	}
	mac, err := request.mac(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(windowsCommunityDisclosureHostEnvelope{Operation: "community-disclosure", Request: request})
	if err != nil {
		t.Fatal(err)
	}
	return request, binding, secret, wire
}

func TestWindowsCommunityDisclosureHostWireMatchesServerVector(t *testing.T) {
	now := time.UnixMilli(1700000000000)
	request, binding, secret, wire := testWindowsDisclosureRequest(t, "prepare", now)
	const expected = "fdec794e34961c6ee4d6136a24bdcfdbe336f786b967c4fd5994c02db64c33be"
	if request.MAC != expected {
		t.Fatalf("Server/Manager MAC mismatch: %s", request.MAC)
	}
	if decoded, err := decodeWindowsCommunityDisclosureHostRequest(wire, binding, secret, now); err != nil || !reflect.DeepEqual(decoded, request) {
		t.Fatalf("valid request denied: %v", err)
	}
	for name, candidate := range map[string][]byte{
		"foreign scope": []byte(strings.Replace(string(wire), request.Scope.GenerationID, strings.Repeat("8", 64), 1)),
		"duplicate":     []byte(strings.Replace(string(wire), `"nonce":`, `"nonce":"`+request.Nonce+`","nonce":`, 1)),
		"unknown":       []byte(strings.Replace(string(wire), `"mac":`, `"unknown":true,"mac":`, 1)),
		"other MAC":     []byte(strings.Replace(string(wire), request.MAC, strings.Repeat("0", 64), 1)),
	} {
		if _, err := decodeWindowsCommunityDisclosureHostRequest(candidate, binding, secret, now); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := decodeWindowsCommunityDisclosureHostRequest(wire, binding, secret, now.Add(5000*time.Millisecond)); err == nil {
		t.Fatal("expired request accepted")
	}
	called := false
	if _, err := answerWindowsCommunityDisclosureHost(context.Background(), wire, binding, secret,
		func() bool { return true }, func(context.Context, windowsCommunityDisclosureHostRequest) error {
			called = true
			return nil
		}); err == nil || called {
		t.Fatal("expired request reached durable transition")
	}
}

func TestWindowsCommunityDisclosureHostRequiresLiveTransitionAndAuthenticatesReply(t *testing.T) {
	request, binding, secret, wire := testWindowsDisclosureRequest(t, "prepare", time.Now())
	called := 0
	apply := func(_ context.Context, actual windowsCommunityDisclosureHostRequest) error {
		called++
		if !reflect.DeepEqual(actual, request) {
			t.Fatal("Host transition changed the authenticated request")
		}
		return nil
	}
	if _, err := answerWindowsCommunityDisclosureHost(context.Background(), wire, binding, secret,
		func() bool { return false }, apply); err == nil || called != 0 {
		t.Fatal("unverified peer reached Host")
	}
	reply, err := answerWindowsCommunityDisclosureHost(context.Background(), wire, binding, secret,
		func() bool { return true }, apply)
	if err != nil || called != 1 {
		t.Fatalf("verified Host transition: %v calls=%d", err, called)
	}
	var response struct {
		Schema int    `json:"schema"`
		Action string `json:"action"`
		Nonce  string `json:"nonce"`
		MAC    string `json:"mac"`
	}
	expected, _ := request.mac(secret, true)
	if json.Unmarshal(reply, &response) != nil || response.Schema != 2 || response.Action != "prepare" ||
		response.Nonce != request.Nonce || response.MAC != hex.EncodeToString(expected) {
		t.Fatalf("Host response was not bound: %s", reply)
	}
	observe, _, _, observeWire := testWindowsDisclosureRequest(t, "observe", time.Now())
	_ = observe
	if _, err := answerWindowsCommunityDisclosureHost(context.Background(), observeWire, binding, secret,
		func() bool { return true }, apply); err == nil || called != 1 {
		t.Fatal("unsigned public observe reached Host transition")
	}
}
