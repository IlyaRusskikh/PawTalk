//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestWindowsFriendDecisionHolderLeaseExactFrame(t *testing.T) {
	device := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32))).Public().(ed25519.PublicKey)
	digest := sha256.Sum256(device)
	signal := make([]byte, 33)
	signal[0] = 5
	a := windowsFriendDecisionHolderLease{Schema: 1,
		Scope: windowsCommunityDisclosureScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
			CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)},
		Head: windowsRelayAuthorityHead{Revision: 7, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)},
		Lineage: windowsFriendDecisionLineage{PredecessorHead: windowsRelayAuthorityHead{Revision: 6,
			Operation: strings.Repeat("7", 64), Digest: strings.Repeat("8", 64)}, TransitionHead: windowsRelayAuthorityHead{
			Revision: 7, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)}, ApprovalDigest: strings.Repeat("9", 64)},
		Decision: windowsFriendDecisionHead{RequesterID: strings.Repeat("a", 64), RequestID: strings.Repeat("b", 64),
			FriendRequestDigest: strings.Repeat("c", 64), RecipientID: strings.Repeat("d", 64),
			CurrentDeviceID: strings.Repeat("e", 64), Epoch: 2, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"},
		Holder: windowsFriendDecisionLeaseHolder{DeviceID: hex.EncodeToString(digest[:]), DeviceKey: base64.RawURLEncoding.EncodeToString(device),
			RosterHead: strings.Repeat("0", 64), SignalPublicKey: base64.RawURLEncoding.EncodeToString(signal), GrantCommitment: strings.Repeat("1", 64)},
		Budget: windowsFriendDecisionLeaseBudget{AudienceCount: 2, MaxCapabilitiesPerRequest: 7,
			MaxEventsPerCapability: 16, MaxEnvelopeBytes: 3072, MaxReservedBytes: 1048576, MaxCapabilityLifetimeMS: 900000},
		CapabilityDigest: strings.Repeat("2", 64), ClientNonce: strings.Repeat("3", 64),
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000029999}
	signed, err := signWindowsFriendDecisionHolderLease(a, []byte(strings.Repeat("q", 32)), time.UnixMilli(a.IssuedAtMS))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := windowsFriendDecisionHolderLeaseFrame(signed)
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("q", 32)))
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || !ed25519.Verify(private.Public().(ed25519.PublicKey), frame, sig) {
		t.Fatal("invalid Host lease signature")
	}
	mutated := signed
	mutated.Holder.GrantCommitment = strings.Repeat("a", 64)
	other, err := windowsFriendDecisionHolderLeaseFrame(mutated)
	if err != nil || ed25519.Verify(private.Public().(ed25519.PublicKey), other, sig) {
		t.Fatal("changed holder grant verified")
	}
	mutated = signed
	mutated.ExpiresAtMS = mutated.IssuedAtMS + 30001
	if _, err := windowsFriendDecisionHolderLeaseFrame(mutated); err == nil {
		t.Fatal("overlong lease")
	}
	mutated = signed
	mutated.Holder.DeviceID = strings.Repeat("a", 64)
	if _, err := windowsFriendDecisionHolderLeaseFrame(mutated); err == nil {
		t.Fatal("changed holder key")
	}
	mutated = signed
	mutated.Budget.MaxCapabilitiesPerRequest = 38
	if _, err := windowsFriendDecisionHolderLeaseFrame(mutated); err == nil {
		t.Fatal("overbudget holder lease")
	}
	// The same public test vector is checked by Server Go and Linux Host Python.
	vector := a
	vector.Holder.DeviceKey = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("r", 32)))
	vector.Holder.DeviceID = hex.EncodeToString(sha256Sum([]byte(strings.Repeat("r", 32))))
	vector.IssuerKeyID = strings.Repeat("4", 64)
	vectorFrame, err := windowsFriendDecisionHolderLeaseFrame(vector)
	if err != nil {
		t.Fatal(err)
	}
	vectorDigest := sha256.Sum256(vectorFrame)
	if hex.EncodeToString(vectorDigest[:]) != "df9a0d8fb18d1275907f16610aa5c16a2b112e774d0f2f1ca8967ce81b283915" {
		t.Fatal("Windows F7 lease frame differs from Server and Linux")
	}
}

func sha256Sum(data []byte) []byte {
	digest := sha256.Sum256(data)
	return digest[:]
}
