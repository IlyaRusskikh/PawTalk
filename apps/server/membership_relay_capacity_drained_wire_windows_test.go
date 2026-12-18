//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestRelayWindowsDrainedAcceptsOnlyExactAuthenticatedReceipt(t *testing.T) {
	var secret [32]byte
	for index := range secret {
		secret[index] = byte(index + 1)
	}
	request := relayWindowsCapacityDrainedFrame{Operation: "capacity-drained", Nonce: strings.Repeat("1", 64),
		RuntimeInstanceID: strings.Repeat("2", 64), CommandRevision: "3",
		CommandDigest: strings.Repeat("4", 64), OperationID: strings.Repeat("5", 64), State: "CLOSED"}
	response := request
	response.Operation = "capacity-drained-accepted"
	encode := func(frame relayWindowsCapacityDrainedFrame) []byte {
		t.Helper()
		frame.MAC = relayWindowsSchemaMAC(secret, relayWindowsCapacityDrainedResponseDomain, frame.fields()...)
		raw, err := json.Marshal(frame)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if err := decodeRelayWindowsCapacityDrainedResponse(encode(response), request, secret); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*relayWindowsCapacityDrainedFrame){
		"wrong nonce":     func(f *relayWindowsCapacityDrainedFrame) { f.Nonce = strings.Repeat("a", 64) },
		"wrong revision":  func(f *relayWindowsCapacityDrainedFrame) { f.CommandRevision = "4" },
		"wrong command":   func(f *relayWindowsCapacityDrainedFrame) { f.CommandDigest = strings.Repeat("a", 64) },
		"wrong operation": func(f *relayWindowsCapacityDrainedFrame) { f.OperationID = strings.Repeat("a", 64) },
		"not closed":      func(f *relayWindowsCapacityDrainedFrame) { f.State = "OPEN" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := response
			mutate(&changed)
			if err := decodeRelayWindowsCapacityDrainedResponse(encode(changed), request, secret); err == nil {
				t.Fatal("accepted a foreign drain receipt")
			}
		})
	}
	valid := encode(response)
	other := secret
	other[0] ^= 1
	if err := decodeRelayWindowsCapacityDrainedResponse(valid, request, other); err == nil {
		t.Fatal("foreign session secret accepted")
	}
	duplicate := append(bytes.Clone(valid[:len(valid)-1]), []byte(`,"state":"CLOSED"}`)...)
	if err := decodeRelayWindowsCapacityDrainedResponse(duplicate, request, secret); err == nil {
		t.Fatal("duplicate response field accepted")
	}
}
