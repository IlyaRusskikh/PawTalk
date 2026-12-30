//go:build windows

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func testWindowsRelayMigrationFrame(t *testing.T, kind windowsRelayMigrationKind, commit bool) ([]byte, []byte, [32]byte) {
	t.Helper()
	secret := [32]byte{1, 2, 3}
	binding := windowsRelayWorkerBinding{Project: "pawtalk-aaaaaaaaaaaa",
		RelayID: strings.Repeat("1", 64), Generation: strings.Repeat("2", 64), RuntimeID: strings.Repeat("3", 32)}
	head := windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("4", 64), Digest: strings.Repeat("5", 64)}
	next := windowsRelayAuthorityHead{Revision: 8, Operation: strings.Repeat("6", 64), Digest: strings.Repeat("7", 64)}
	var successor *windowsRelayAuthorityHead
	if commit {
		successor = &next
	}
	request, err := makeWindowsRelayMigrationWorkerRequest(kind, commit, binding, head, successor,
		next.Operation, strings.Repeat("8", 64), secret)
	if err != nil {
		t.Fatal(err)
	}
	var sent windowsRelayMigrationFrame
	if json.Unmarshal(request, &sent) != nil || sent.Key != hex.EncodeToString(secret[:]) ||
		len(request) > windowsRelayMigrationFrameLimit || request[len(request)-1] != '\n' {
		t.Fatal("worker request was not bounded and canonical")
	}
	requestDomain, responseDomain, _ := windowsRelayMigrationDomains(kind, commit)
	wantRequestMAC, err := windowsRelayHostFrameMAC(secret, requestDomain, windowsRelayMigrationFields(sent, commit))
	if err != nil || sent.MAC != hex.EncodeToString(wantRequestMAC) {
		t.Fatal("worker request does not match the Server MAC frame")
	}
	sent.Key = ""
	sent.Successor = &next
	wantResponseMAC, err := windowsRelayHostFrameMAC(secret, responseDomain, windowsRelayMigrationFields(sent, true))
	if err != nil {
		t.Fatal(err)
	}
	sent.MAC = hex.EncodeToString(wantResponseMAC)
	response, err := json.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	return request, append(response, '\n'), secret
}

func TestWindowsRelayMigrationWireExactPlanCommitAndRetry(t *testing.T) {
	for _, kind := range []windowsRelayMigrationKind{windowsRelayPreacceptMigration, windowsRelayDecisionMigration} {
		for _, commit := range []bool{false, true} {
			name := string(kind) + "/plan"
			if commit {
				name = string(kind) + "/commit"
			}
			t.Run(name, func(t *testing.T) {
				request, response, secret := testWindowsRelayMigrationFrame(t, kind, commit)
				first, err := verifyWindowsRelayMigrationWorkerResponse(kind, commit, request, response, secret)
				if err != nil || first.Revision != 8 {
					t.Fatalf("exact response rejected: %v", err)
				}
				second, err := verifyWindowsRelayMigrationWorkerResponse(kind, commit, request, response, secret)
				if err != nil || second != first {
					t.Fatal("exact retry changed the worker result")
				}
				for name, changed := range map[string][]byte{
					"missing newline": bytes.TrimSuffix(response, []byte{'\n'}),
					"wrong scope":     bytes.Replace(response, []byte("pawtalk-aaaaaaaaaaaa"), []byte("pawtalk-bbbbbbbbbbbb"), 1),
					"wrong successor": bytes.Replace(response, []byte(strings.Repeat("7", 64)), []byte(strings.Repeat("9", 64)), 1),
					"duplicate field": bytes.Replace(response, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
					"extra field":     bytes.Replace(response, []byte(`"version":1`), []byte(`"version":1,"extra":1`), 1),
				} {
					if _, err := verifyWindowsRelayMigrationWorkerResponse(kind, commit, request, changed, secret); err == nil {
						t.Fatalf("%s response accepted", name)
					}
				}
				wrongSecret := secret
				wrongSecret[0] ^= 0xff
				if _, err := verifyWindowsRelayMigrationWorkerResponse(kind, commit, request, response, wrongSecret); err == nil {
					t.Fatal("foreign Host key accepted")
				}
				changedRequest := bytes.Replace(request, []byte(strings.Repeat("8", 64)),
					[]byte(strings.Repeat("9", 64)), 1)
				if _, err := verifyWindowsRelayMigrationWorkerResponse(kind, commit, changedRequest, response, secret); err == nil {
					t.Fatal("request with altered nonce and stale MAC accepted")
				}
				wrongKind := windowsRelayDecisionMigration
				if kind == wrongKind {
					wrongKind = windowsRelayPreacceptMigration
				}
				if _, err := verifyWindowsRelayMigrationWorkerResponse(wrongKind, commit, request, response, secret); err == nil {
					t.Fatal("foreign worker purpose accepted")
				}
			})
		}
	}
}

func TestWindowsRelayMigrationWireRequiresExactStoppedSuccessor(t *testing.T) {
	request, response, secret := testWindowsRelayMigrationFrame(t, windowsRelayDecisionMigration, true)
	var sent windowsRelayMigrationFrame
	if json.Unmarshal(request, &sent) != nil || sent.Successor == nil {
		t.Fatal("missing test successor")
	}
	sent.Successor.Revision++
	if _, err := makeWindowsRelayMigrationWorkerRequest(windowsRelayDecisionMigration, true,
		sent.Binding, sent.Head, sent.Successor, sent.Operation, sent.Nonce, secret); err == nil {
		t.Fatal("non-adjacent Host head accepted")
	}
	if _, err := makeWindowsRelayMigrationWorkerRequest(windowsRelayDecisionMigration, false,
		sent.Binding, sent.Head, sent.Successor, sent.Operation, sent.Nonce, secret); err == nil {
		t.Fatal("plan accepted caller-supplied successor")
	}
	var reply windowsRelayMigrationFrame
	if json.Unmarshal(response, &reply) != nil || reply.Successor == nil {
		t.Fatal("missing test response successor")
	}
	reply.Nonce = strings.Repeat("9", 64)
	_, responseDomain, _ := windowsRelayMigrationDomains(windowsRelayDecisionMigration, true)
	mac, _ := windowsRelayHostFrameMAC(secret, responseDomain, windowsRelayMigrationFields(reply, true))
	reply.MAC = hex.EncodeToString(mac)
	forged, _ := json.Marshal(reply)
	if _, err := verifyWindowsRelayMigrationWorkerResponse(windowsRelayDecisionMigration, true,
		request, append(forged, '\n'), secret); err == nil {
		t.Fatal("validly MACed response for a different nonce accepted")
	}
}
