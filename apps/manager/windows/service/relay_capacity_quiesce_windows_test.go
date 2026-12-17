//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testWindowsRelayCapacityQuiesceWire(t *testing.T, now int64) ([]byte, windowsRelayWorkerBinding, string, [32]byte) {
	t.Helper()
	binding := windowsRelayWorkerBinding{Project: "pawtalk-123456789abc", RelayID: strings.Repeat("a", 64),
		Generation: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32)}
	runtimeID := strings.Repeat("d", 64)
	secret := [32]byte{1, 2, 3}
	request := windowsRelayCapacityQuiesceRequest{Project: binding.Project, RelayID: binding.RelayID,
		Generation: binding.Generation, RuntimeID: binding.RuntimeID, RuntimeInstanceID: runtimeID,
		IntentDigest: strings.Repeat("e", 64), OperationID: strings.Repeat("f", 64), Nonce: strings.Repeat("1", 64),
		FRevision: "2", FOperation: strings.Repeat("2", 64), FDigest: strings.Repeat("3", 64),
		PolicyDigest: strings.Repeat("4", 64), IssuedAtMS: strconv.FormatInt(now-100, 10),
		ExpiresAtMS: strconv.FormatInt(now+4900, 10)}
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityQuiesceRequestDomain, request.fields())
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	wire, _ := json.Marshal(struct {
		Operation string                             `json:"operation"`
		Request   windowsRelayCapacityQuiesceRequest `json:"request"`
	}{"capacity-quiesce", request})
	return wire, binding, runtimeID, secret
}

func TestWindowsRelayCapacityQuiesceWireRejectsReplayAndChange(t *testing.T) {
	now := time.Now().UnixMilli()
	wire, binding, runtimeID, secret := testWindowsRelayCapacityQuiesceWire(t, now)
	if _, err := verifyWindowsRelayCapacityQuiesceRequest(wire, binding, runtimeID, secret, now); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string][]byte{
		"foreign runtime": []byte(strings.Replace(string(wire), runtimeID, strings.Repeat("9", 64), 1)),
		"changed digest":  []byte(strings.Replace(string(wire), strings.Repeat("4", 64), strings.Repeat("5", 64), 1)),
		"noncanonical":    append([]byte(" "), wire...),
		"duplicate field": []byte(strings.Replace(string(wire), `"nonce":`, `"nonce":"`+strings.Repeat("1", 64)+`","nonce":`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyWindowsRelayCapacityQuiesceRequest(changed, binding, runtimeID, secret, now); err == nil {
				t.Fatal("changed quiesce request accepted")
			}
		})
	}
	if _, err := verifyWindowsRelayCapacityQuiesceRequest(wire, binding, runtimeID, secret, now+5000); err == nil {
		t.Fatal("expired quiesce request accepted")
	}
}
