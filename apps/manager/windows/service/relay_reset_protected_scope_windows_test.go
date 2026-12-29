//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsProtectedResetRecordBindsConsentAndPolicy(t *testing.T) {
	consent := windowsRelayResetConsent{Schema: 1, Project: "pawtalk-" + strings.Repeat("1", 12),
		RelayID: strings.Repeat("2", 64), PreviousGeneration: strings.Repeat("3", 64),
		Generation: strings.Repeat("4", 64)}
	consent.WindowsConsent.Proposal = strings.Repeat("5", 64)
	consent.Head.Revision = 1
	consent.Head.Operation, consent.Head.Digest = strings.Repeat("6", 64), strings.Repeat("7", 64)
	consentRaw, err := json.Marshal(consent)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(consentRaw)
	record := windowsRelayProtectedResetRecord{Schema: 1, ConsentSHA256: hex.EncodeToString(digest[:]),
		Project: consent.Project, RelayID: consent.RelayID, PreviousGeneration: consent.PreviousGeneration,
		Generation: consent.Generation, Proposal: consent.WindowsConsent.Proposal,
		PreviousHead: windowsRelayDenyTransitionHead{Revision: 7, Operation: strings.Repeat("8", 64), Digest: strings.Repeat("9", 64)},
		Head:         windowsRelayDenyTransitionHead{Revision: 1, Operation: consent.Head.Operation, Digest: consent.Head.Digest},
		PolicyDigest: strings.Repeat("a", 64)}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeWindowsRelayProtectedResetRecord(raw, consentRaw, strings.Repeat("b", 32)); err != nil {
		t.Fatal(err)
	}
	otherConsent := consent
	otherConsent.Head.Digest = strings.Repeat("c", 64)
	otherRaw, _ := json.Marshal(otherConsent)
	if _, err := decodeWindowsRelayProtectedResetRecord(raw, otherRaw, strings.Repeat("b", 32)); err == nil {
		t.Fatal("accepted changed operator consent")
	}
	changed := record
	changed.Head.Digest = strings.Repeat("c", 64)
	changedRaw, _ := json.Marshal(changed)
	if _, err := decodeWindowsRelayProtectedResetRecord(changedRaw, consentRaw, strings.Repeat("b", 32)); err == nil {
		t.Fatal("accepted reset head different from operator consent")
	}
	if _, err := decodeWindowsRelayProtectedResetRecord(append(raw, ' '), consentRaw, strings.Repeat("b", 32)); err == nil {
		t.Fatal("accepted noncanonical record")
	}
	if _, err := decodeWindowsRelayProtectedResetRecord(raw, consentRaw, "not-a-runtime"); err == nil {
		t.Fatal("accepted invalid runtime binding")
	}
}
