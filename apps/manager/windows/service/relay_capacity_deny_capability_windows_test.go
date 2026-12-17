//go:build windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testWindowsRelayDenyCapabilityWire(t *testing.T, binding windowsRelayWorkerBinding,
	secret [32]byte, now int64) []byte {
	t.Helper()
	request := windowsRelayDenyCapabilityRequest{windowsRelayWorkerBinding: binding,
		Nonce: strings.Repeat("a", 64), Version: 1, IssuedAtMS: now - 100, ExpiresAtMS: now + 4900}
	request.Head.Revision = 2
	request.Head.Operation = strings.Repeat("b", 64)
	request.Head.Digest = strings.Repeat("c", 64)
	fields := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		request.Nonce, "1", strconv.FormatInt(request.IssuedAtMS, 10),
		strconv.FormatInt(request.ExpiresAtMS, 10), "2", request.Head.Operation, request.Head.Digest}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayDenyCapabilityRequestDomain, fields)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	wire, _ := json.Marshal(struct {
		Operation string                            `json:"operation"`
		Request   windowsRelayDenyCapabilityRequest `json:"request"`
	}{"deny-policy-capabilities", request})
	return wire
}

func TestWindowsRelayDenyCapabilityWireAndNativeDispatch(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("2", 64), Generation: strings.Repeat("3", 64), RuntimeID: strings.Repeat("4", 32)}
	secret := [32]byte{1, 2, 3}
	wire := testWindowsRelayDenyCapabilityWire(t, binding, secret, 1000)
	if _, _, err := verifyWindowsRelayDenyCapabilityRequest(wire, binding, secret, 1000); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string][]byte{
		"wrong mac":       []byte(strings.Replace(string(wire), `"mac":"`, `"mac":"f`, 1)),
		"wrong binding":   []byte(strings.Replace(string(wire), binding.Project, "pawtalk-ffffffffffff", 1)),
		"wrong head":      []byte(strings.Replace(string(wire), `"revision":2`, `"revision":3`, 1)),
		"duplicate field": []byte(strings.Replace(string(wire), `"version":1`, `"version":1,"version":1`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := verifyWindowsRelayDenyCapabilityRequest(changed, binding, secret, 1000); err == nil {
				t.Fatal("accepted changed capability")
			}
		})
	}
	if _, _, err := verifyWindowsRelayDenyCapabilityRequest(wire, binding, secret, 5900); err == nil {
		t.Fatal("accepted expired capability")
	}
	session, err := newWindowsRelayCommunityAuthoritySession(strings.Repeat("5", 64), binding, "",
		func(context.Context, []byte, func() bool) ([]byte, error) {
			t.Fatal("native request reached worker")
			return nil, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	session.mu.Lock()
	session.issued = true
	session.mu.Unlock()
	// An invalid capability exits before Host IO and must not enter handle()
	// while its session lock is already owned by the native dispatcher.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := handleWindowsRelayNativeCommunityCall(ctx, session, []byte(`{"operation":"deny-policy-capabilities","request":{}}`),
			func() bool { return true }, t.TempDir(), nil, strings.Repeat("6", 64))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted malformed capability")
		}
	case <-ctx.Done():
		t.Fatal("native capability dispatch deadlocked")
	}
}
