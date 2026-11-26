package main

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestQueuedFriendSenderProofRequiresCurrentDeviceAfterRosterExpiry(t *testing.T) {
	root := newTestMemberSigner(40).root
	writer := newTestMemberSigner(41).device
	device := newTestMemberSigner(42).device
	submitted := time.Unix(1_700_000_000, 0)
	previous := signTestRelayRoster(t, root, writer, verifiedRelayRoster{}, submitted, device)
	verified := verifiedTestRelayRoster(t, previous)
	encoded, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	address := relaypolicy.FriendRequestAddress{SenderRoster: string(encoded), SenderRosterVerifiedAtMS: submitted.UnixMilli()}
	old := storedRelayRoster{verifiedRelayRoster: verified}
	later := submitted.Add(15 * time.Minute)
	next := previous
	next.Record.Revision++
	next.Record.Predecessor = verified.head
	next.Record.ExpiresMS = later.Add(10 * time.Minute).UnixMilli()
	current := func(roster relayRosterProof) storedRelayRoster {
		return storedRelayRoster{verifiedRelayRoster: verifiedTestRelayRoster(t, signTestRelayRosterRecord(t, roster, writer))}
	}
	renewed := current(next)
	deviceKey := device.Public().(ed25519.PublicKey)
	proof := relaySignalIdentityProof{Version: 1, ProfileID: verified.profileID,
		DeviceID: publicKeyID(deviceKey), RosterHead: verified.head,
		SignalPublicKey: b64.EncodeToString(append([]byte{5}, make([]byte, 32)...))}
	frame, err := signatureFrame(relaySignalIdentityDomain, "1", proof.ProfileID, proof.DeviceID, proof.RosterHead, proof.SignalPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = b64.EncodeToString(ed25519.Sign(device, frame))

	legacy, err := resolveFriendRequestSenderProof(proof, relaypolicy.FriendRequestAddress{}, old, submitted)
	if err != nil || legacy.PreviousRoster != nil || legacy.VerifiedAtMS != 0 {
		t.Fatalf("same-head legacy: %+v, %v", legacy, err)
	}
	reply, err := resolveFriendRequestSenderProof(proof, address, renewed, later)
	if err != nil || reply.PreviousRoster == nil || reply.PreviousRoster.Record.Signature != previous.Record.Signature ||
		reply.VerifiedAtMS != submitted.UnixMilli() || reply.Roster.Record.Signature != renewed.proof.Record.Signature {
		t.Fatalf("renewed: %+v, %v", reply, err)
	}

	revocation := next
	revocation.Record.Devices = []relayRosterDevice{{DeviceID: next.Approval.WriterDevice, DeviceKey: next.Approval.WriterKey}}
	fork := next
	fork.Record.Predecessor = strings.Repeat("a", 64)
	quarantined := renewed
	quarantined.quarantined = true
	futureCapture := address
	futureCapture.SenderRosterVerifiedAtMS = later.Add(time.Millisecond).UnixMilli()
	expiredCapture := address
	expiredCapture.SenderRosterVerifiedAtMS = previous.Record.ExpiresMS
	for _, tc := range []struct {
		name    string
		address relaypolicy.FriendRequestAddress
		current storedRelayRoster
		time    time.Time
	}{
		{"missing archive", relaypolicy.FriendRequestAddress{}, renewed, later},
		{"revoked device", address, current(revocation), later},
		{"adjacent fork", address, current(fork), later},
		{"quarantined roster", address, quarantined, later},
		{"expired current roster", address, renewed, time.UnixMilli(next.Record.ExpiresMS)},
		{"expired without renewal", address, old, later},
		{"future capture", futureCapture, renewed, later},
		{"expired at capture", expiredCapture, renewed, later},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := resolveFriendRequestSenderProof(proof, tc.address, tc.current, tc.time); err == nil {
				t.Fatal("resolved unauthorized queued sender")
			}
		})
	}
}
