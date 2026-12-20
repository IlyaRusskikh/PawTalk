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

func testWindowsRelayDenyTransitionRequest(t *testing.T, binding windowsRelayWorkerBinding,
	secret [32]byte, action string, change *windowsRelayDenyTransitionChange) []byte {
	t.Helper()
	now := time.Now().UnixMilli()
	request := windowsRelayDenyTransitionRequest{windowsRelayWorkerBinding: binding,
		Nonce: strings.Repeat("a", 64), Version: 1, IssuedAtMS: now - 50, ExpiresAtMS: now + 4900,
		Action: action, Predecessor: windowsRelayDenyTransitionHead{2, strings.Repeat("b", 64), strings.Repeat("c", 64)},
		Successor:    windowsRelayDenyTransitionHead{3, strings.Repeat("d", 64), strings.Repeat("e", 64)},
		PolicyDigest: strings.Repeat("f", 64), Change: change}
	changeFields, err := change.fields()
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{binding.Project, binding.RelayID, binding.Generation, binding.RuntimeID,
		request.Nonce, "1", strconv.FormatInt(request.IssuedAtMS, 10), strconv.FormatInt(request.ExpiresAtMS, 10),
		request.PolicyDigest, action}
	fields = append(fields, request.Predecessor.fields()...)
	fields = append(fields, request.Successor.fields()...)
	fields = append(fields, changeFields...)
	mac, err := windowsRelayHostFrameMAC(secret, windowsRelayDenyTransitionRequestDomain, fields)
	if err != nil {
		t.Fatal(err)
	}
	request.MAC = hex.EncodeToString(mac)
	wire, err := json.Marshal(struct {
		Operation string                            `json:"operation"`
		Request   windowsRelayDenyTransitionRequest `json:"request"`
	}{"deny-policy-transition", request})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestWindowsRelayDenyTransitionWireRequiresExactSignedScope(t *testing.T) {
	binding := windowsRelayWorkerBinding{Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("2", 64), Generation: strings.Repeat("3", 64), RuntimeID: strings.Repeat("4", 32)}
	secret := [32]byte{1, 2, 3}
	for _, change := range []*windowsRelayDenyTransitionChange{nil,
		{ProfileID: strings.Repeat("5", 64), ExpectedRevision: 1, Banned: true, ChangedAtMS: 100}} {
		wire := testWindowsRelayDenyTransitionRequest(t, binding, secret, "prepare", change)
		if _, _, err := verifyWindowsRelayDenyTransitionRequest(wire, binding, secret, time.Now()); err != nil {
			t.Fatal(err)
		}
		for _, tampered := range [][]byte{
			[]byte(strings.Replace(string(wire), `"action":"prepare"`, `"action":"finalize"`, 1)),
			[]byte(strings.Replace(string(wire), `"revision":3`, `"revision":4`, 1)),
			[]byte(strings.Replace(string(wire), binding.Project, "pawtalk-ffffffffffff", 1)),
			[]byte(strings.Replace(string(wire), `"version":1`, `"version":1,"version":1`, 1)),
		} {
			if _, _, err := verifyWindowsRelayDenyTransitionRequest(tampered, binding, secret, time.Now()); err == nil {
				t.Fatal("accepted changed v3 transition")
			}
		}
		if _, _, err := verifyWindowsRelayDenyTransitionRequest(wire, binding, secret,
			time.Now().Add(6*time.Second)); err == nil {
			t.Fatal("accepted expired v3 transition")
		}
	}
}

func TestWindowsRelayDenyTransitionPolicyProjectsExactRows(t *testing.T) {
	doc := windowsRelayDenyPolicyDocument{rows: []any{[]any{strings.Repeat("1", 64), true,
		json.Number("2"), json.Number("10")}}}
	rows, digest, err := doc.projectedRows(nil)
	if err != nil || len(rows) != 1 || !windowsRelayLaunchHex(digest, 64) {
		t.Fatal("unchanged projection failed", err)
	}
	change := &windowsRelayDenyTransitionChange{ProfileID: strings.Repeat("2", 64),
		ExpectedRevision: 0, Banned: true, ChangedAtMS: 20}
	rows, changedDigest, err := doc.projectedRows(change)
	if err != nil || len(rows) != 2 || changedDigest == digest || len(doc.rows) != 1 {
		t.Fatal("moderation projection failed", err)
	}
	change.ExpectedRevision = 1
	if _, _, err := doc.projectedRows(change); err == nil {
		t.Fatal("accepted stale moderation revision")
	}
}
