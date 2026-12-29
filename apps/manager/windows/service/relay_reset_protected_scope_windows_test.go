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
	request, err := newWindowsRelayInstalledPlanRequest(windowsRelayQualifiedTestDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	plan := fixtureWindowsRelayInstalledPlanFields(request)
	plan["genesis"] = ""
	plan["volume"] = plan["project"]
	offer := windowsRelayResetOffer{windowsRelayResetProposal: windowsRelayResetProposal{
		Proposal: strings.Repeat("5", 64), Mode: "new", PreviousGeneration: plan["generation"]},
		Plan: fixtureWindowsRelayPlanJSON(t, plan)}
	offer.Room.VolumeSerial, offer.Room.FileIndex = "00000001", "0000000000000001"
	consent := windowsRelayResetConsent{Schema: 1, Project: plan["project"],
		RelayID: plan["relayId"], PreviousGeneration: plan["generation"],
		Generation: strings.Repeat("4", 64)}
	consent.WindowsConsent.Proposal = strings.Repeat("5", 64)
	consent.WindowsConsent.Witness.Installed = plan["installedSHA256"]
	consent.WindowsConsent.Witness.Server = plan["serverSHA256"]
	consent.WindowsConsent.Witness.Room = offer.Room
	consent.Volume = plan["volume"]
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
		PolicyDigest: strings.Repeat("a", 64), Request: request, Offer: offer}
	freshInspection := record
	freshInspection.Request.Nonce = strings.Repeat("d", 32)
	freshInspection.Request.RuntimeID = strings.Repeat("e", 32)
	if !record.sameDurableDecision(freshInspection) {
		t.Fatal("fresh read-only inspection invalidated the same durable decision")
	}
	freshInspection.PolicyDigest = strings.Repeat("f", 64)
	if record.sameDurableDecision(freshInspection) {
		t.Fatal("changed deny-policy accepted as the same durable decision")
	}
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
