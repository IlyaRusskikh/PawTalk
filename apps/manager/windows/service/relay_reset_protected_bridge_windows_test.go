//go:build windows

package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
	"testing"
)

func TestWindowsProtectedResetIsolatedReceiptPinsPolicyAndRetirement(t *testing.T) {
	scope := windowsRelayProtectedResetScope{
		Project: "pawtalk-" + strings.Repeat("1", 12), RelayID: strings.Repeat("2", 64),
		PreviousGeneration: strings.Repeat("3", 64), Generation: strings.Repeat("4", 64),
		RuntimeID:    strings.Repeat("5", 32),
		PreviousHead: windowsRelayDenyTransitionHead{Revision: 7, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)},
		Head:         windowsRelayDenyTransitionHead{Revision: 1, Operation: strings.Repeat("8", 64), Digest: strings.Repeat("9", 64)},
		PolicyDigest: strings.Repeat("a", 64), Proposal: strings.Repeat("b", 64),
	}
	if !scope.valid() {
		t.Fatal("invalid fixture scope")
	}
	secret := [32]byte{1, 2, 3}
	nonce, restore, retirement := strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)
	fields := []string{scope.Project, scope.RelayID, scope.Generation, scope.RuntimeID, nonce,
		scope.RelayID, scope.PreviousGeneration, strconv.FormatUint(scope.Head.Revision, 10),
		scope.Head.Operation, scope.Head.Digest, restore, "windows-ntfs-retirement", retirement,
		"relay-deny-policy", "3"}
	fields = append(fields, scope.PreviousHead.fields()...)
	fields = append(fields, scope.PolicyDigest)
	mac, err := windowsRelayHostFrameMAC(secret, "pawtalk-relay-reset-isolated-v1", fields)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"operation":"isolated","mac":"` + hex.EncodeToString(mac) + `"}`)
	if err := verifyWindowsRelayProtectedResetIsolated(raw, scope, secret, nonce, restore, retirement); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string]func() error{
		"changed retirement": func() error {
			return verifyWindowsRelayProtectedResetIsolated(raw, scope, secret, nonce, restore, strings.Repeat("f", 64))
		},
		"changed policy": func() error {
			altered := scope
			altered.PolicyDigest = strings.Repeat("f", 64)
			return verifyWindowsRelayProtectedResetIsolated(raw, altered, secret, nonce, restore, retirement)
		},
		"changed predecessor": func() error {
			altered := scope
			altered.PreviousHead.Digest = strings.Repeat("f", 64)
			return verifyWindowsRelayProtectedResetIsolated(raw, altered, secret, nonce, restore, retirement)
		},
		"changed worker": func() error {
			return verifyWindowsRelayProtectedResetIsolated(raw, scope, secret, strings.Repeat("f", 64), restore, retirement)
		},
		"missing restore": func() error {
			return verifyWindowsRelayProtectedResetIsolated(raw, scope, secret, nonce, "", retirement)
		},
		"duplicate field": func() error {
			duplicate := bytes.Replace(raw, []byte(`"operation":`), []byte(`"operation":"isolated","operation":`), 1)
			return verifyWindowsRelayProtectedResetIsolated(duplicate, scope, secret, nonce, restore, retirement)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if changed() == nil {
				t.Fatal("accepted changed receipt")
			}
		})
	}
}

func TestWindowsProtectedResetPeerFramesAreBounded(t *testing.T) {
	for _, value := range []string{"", "x", strings.Repeat("x", windowsRelayResetPeerFrameLimit)} {
		if _, err := readWindowsRelayProtectedResetLine(bufio.NewReader(strings.NewReader(value + "\n"))); err == nil && (value == "" || len(value) >= windowsRelayResetPeerFrameLimit) {
			t.Fatal("accepted invalid frame length")
		}
	}
	var output bytes.Buffer
	if err := writeWindowsRelayProtectedResetLine(&output, []byte(`{"ready":true}`)); err != nil || output.String() != "{\"ready\":true}\n" {
		t.Fatalf("write: %v, %q", err, output.String())
	}
	if err := writeWindowsRelayProtectedResetLine(io.Discard, bytes.Repeat([]byte("x"), windowsRelayResetPeerFrameLimit)); err == nil {
		t.Fatal("accepted oversized output")
	}
}
