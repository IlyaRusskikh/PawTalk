package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestFriendDecisionV7HolderBatchConsumesOneFreshBrokerProofPerHolder(t *testing.T) {
	holders := []relayFriendDecisionV7HolderRequest{
		{RecipientDeviceID: strings.Repeat("a", 64)},
		{RecipientDeviceID: strings.Repeat("b", 64)},
	}
	var available, confirms, consumed int
	confirm := func() error {
		if available != 0 {
			return errors.New("unconsumed broker proof")
		}
		available, confirms = 1, confirms+1
		return nil
	}
	query := func(holder relayFriendDecisionV7HolderRequest) (relayFriendDecisionV7HolderLease, error) {
		if available != 1 {
			return relayFriendDecisionV7HolderLease{}, errors.New("one-use Host proof missing")
		}
		available, consumed = 0, consumed+1
		return relayFriendDecisionV7HolderLease{Holder: relayFriendDecisionV7LeaseHolder{
			DeviceID: holder.RecipientDeviceID}}, nil
	}
	leases, err := collectFriendDecisionV7HolderLeases(holders, confirm, query)
	if err != nil || len(leases) != 2 || confirms != 2 || consumed != 2 || available != 0 ||
		leases[0].Holder.DeviceID != holders[0].RecipientDeviceID ||
		leases[1].Holder.DeviceID != holders[1].RecipientDeviceID {
		t.Fatalf("two one-use Host proofs not consumed exactly: %d %d %d %v", confirms, consumed, available, err)
	}
	confirms, consumed, available = 0, 0, 0
	leases, err = collectFriendDecisionV7HolderLeases(holders, confirm,
		func(holder relayFriendDecisionV7HolderRequest) (relayFriendDecisionV7HolderLease, error) {
			if consumed == 1 {
				return relayFriendDecisionV7HolderLease{}, errors.New("second Host lease denied")
			}
			return query(holder)
		})
	if err == nil || leases != nil || confirms != 2 || consumed != 1 {
		t.Fatalf("second Host denial retained a partial batch: %d %d %v", confirms, consumed, err)
	}
}

func TestFriendDecisionV7SeventeenHolderDeadlineRejectsPartialSet(t *testing.T) {
	holders := make([]relayFriendDecisionV7HolderRequest, 17)
	for index := range holders {
		holders[index].RecipientDeviceID = strings.Repeat(string(rune('a'+index)), 64)
	}
	elapsed := 0
	leases, err := collectFriendDecisionV7HolderLeases(holders,
		func() error {
			elapsed += 300 // one bounded Host exchange per holder
			if elapsed >= 5000 {
				return errors.New("five-second request deadline")
			}
			return nil
		}, func(holder relayFriendDecisionV7HolderRequest) (relayFriendDecisionV7HolderLease, error) {
			return relayFriendDecisionV7HolderLease{Holder: relayFriendDecisionV7LeaseHolder{
				DeviceID: holder.RecipientDeviceID}}, nil
		})
	if err == nil || leases != nil || elapsed < 5000 {
		t.Fatal("expired 17-holder request returned a partial set")
	}
}

func TestFriendDecisionV7HolderLeaseIsSignedAndTypeNeutral(t *testing.T) {
	issuer := ed25519.NewKeyFromSeed(bytesRepeated(0x71, 32))
	holderKey := ed25519.NewKeyFromSeed(bytesRepeated(0x72, 32)).Public().(ed25519.PublicKey)
	signal := make([]byte, 33)
	signal[0] = 0x05
	lease := relayFriendDecisionV7HolderLease{Schema: 1,
		Scope: relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef",
			ServerID: strings.Repeat("1", 32), CutoverDigest: strings.Repeat("2", 64),
			RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)},
		Head: relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("5", 64),
			Digest: strings.Repeat("6", 64)},
		Lineage: relayFriendDecisionHostLineage{
			PredecessorHead: relayHostAuthorityHead{Revision: 6,
				Operation: strings.Repeat("7", 64), Digest: strings.Repeat("8", 64)},
			TransitionHead: relayHostAuthorityHead{Revision: 7,
				Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)},
			ApprovalDigest: strings.Repeat("9", 64)},
		Decision: friendDecisionVerifyHead{RequesterID: strings.Repeat("a", 64),
			RequestID: strings.Repeat("b", 64), FriendRequestDigest: strings.Repeat("c", 64),
			RecipientID: strings.Repeat("d", 64), CurrentDeviceID: strings.Repeat("e", 64),
			Epoch: 2, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"},
		Holder: relayFriendDecisionV7LeaseHolder{
			DeviceID:        publicKeyID(holderKey),
			DeviceKey:       base64.RawURLEncoding.EncodeToString(holderKey),
			RosterHead:      strings.Repeat("0", 64),
			SignalPublicKey: base64.RawURLEncoding.EncodeToString(signal),
			GrantCommitment: strings.Repeat("1", 64)},
		Budget: relayFriendDecisionV7LeaseBudget{AudienceCount: 2, MaxCapabilitiesPerRequest: 7,
			MaxEventsPerCapability: 16, MaxEnvelopeBytes: 3072, MaxReservedBytes: 1048576, MaxCapabilityLifetimeMS: 900000},
		CapabilityDigest: strings.Repeat("2", 64), ClientNonce: strings.Repeat("3", 64),
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000029999,
		IssuerKeyID: publicKeyID(issuer.Public().(ed25519.PublicKey))}
	frame, err := lease.frame()
	if err != nil {
		t.Fatal(err)
	}
	lease.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer, frame))
	if !lease.verifySignature(issuer.Public().(ed25519.PublicKey), lease.IssuedAtMS) {
		t.Fatal("exact signed lease rejected")
	}
	for _, mutation := range []func(*relayFriendDecisionV7HolderLease){
		func(l *relayFriendDecisionV7HolderLease) { l.CapabilityDigest = strings.Repeat("4", 64) },
		func(l *relayFriendDecisionV7HolderLease) { l.Decision.HeadDigest = strings.Repeat("4", 64) },
		func(l *relayFriendDecisionV7HolderLease) { l.Holder.GrantCommitment = strings.Repeat("4", 64) },
		func(l *relayFriendDecisionV7HolderLease) { l.Holder.SignalPublicKey = "bad" },
		func(l *relayFriendDecisionV7HolderLease) { l.Lineage.ApprovalDigest = strings.Repeat("4", 64) },
		func(l *relayFriendDecisionV7HolderLease) { l.ExpiresAtMS += 2 },
		func(l *relayFriendDecisionV7HolderLease) { l.Budget.MaxCapabilitiesPerRequest = 38 },
		func(l *relayFriendDecisionV7HolderLease) { l.Budget.MaxReservedBytes = 1 << 31 },
	} {
		changed := lease
		mutation(&changed)
		if changed.verifySignature(issuer.Public().(ed25519.PublicKey), changed.IssuedAtMS) {
			t.Fatal("altered lease verified")
		}
	}
	if lease.verifySignature(issuer.Public().(ed25519.PublicKey), lease.ExpiresAtMS) {
		t.Fatal("expired lease verified")
	}
}

func TestFriendDecisionV7HolderLeaseCrossLanguageFrame(t *testing.T) {
	device := bytesRepeated(0x72, 32)
	deviceID := sha256.Sum256(device)
	signal := make([]byte, 33)
	signal[0] = 5
	a := relayFriendDecisionV7HolderLease{Schema: 1,
		Scope: relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: strings.Repeat("1", 32),
			CutoverDigest: strings.Repeat("2", 64), RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64)},
		Head: relayHostAuthorityHead{Revision: 7, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)},
		Lineage: relayFriendDecisionHostLineage{PredecessorHead: relayHostAuthorityHead{Revision: 6,
			Operation: strings.Repeat("7", 64), Digest: strings.Repeat("8", 64)}, TransitionHead: relayHostAuthorityHead{
			Revision: 7, Operation: strings.Repeat("5", 64), Digest: strings.Repeat("6", 64)}, ApprovalDigest: strings.Repeat("9", 64)},
		Decision: friendDecisionVerifyHead{RequesterID: strings.Repeat("a", 64), RequestID: strings.Repeat("b", 64),
			FriendRequestDigest: strings.Repeat("c", 64), RecipientID: strings.Repeat("d", 64),
			CurrentDeviceID: strings.Repeat("e", 64), Epoch: 2, HeadDigest: strings.Repeat("f", 64), Phase: "ACTIVE"},
		Holder: relayFriendDecisionV7LeaseHolder{DeviceID: hex.EncodeToString(deviceID[:]),
			DeviceKey: base64.RawURLEncoding.EncodeToString(device), RosterHead: strings.Repeat("0", 64),
			SignalPublicKey: base64.RawURLEncoding.EncodeToString(signal), GrantCommitment: strings.Repeat("1", 64)},
		Budget: relayFriendDecisionV7LeaseBudget{AudienceCount: 2, MaxCapabilitiesPerRequest: 7,
			MaxEventsPerCapability: 16, MaxEnvelopeBytes: 3072, MaxReservedBytes: 1048576, MaxCapabilityLifetimeMS: 900000},
		CapabilityDigest: strings.Repeat("2", 64), ClientNonce: strings.Repeat("3", 64),
		IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000029999, IssuerKeyID: strings.Repeat("4", 64)}
	frame, err := a.frame()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(frame)
	if got := hex.EncodeToString(digest[:]); got != "df9a0d8fb18d1275907f16610aa5c16a2b112e774d0f2f1ca8967ce81b283915" {
		t.Fatalf("Go/Linux F7 lease frame mismatch: %s", got)
	}
}
