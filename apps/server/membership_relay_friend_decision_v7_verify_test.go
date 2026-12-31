package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestFriendDecisionV7TransferAckConfirmationRequireTypedPredecessor(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	root := ed25519.NewKeyFromSeed(bytesRepeated(0x11, 32))
	from := ed25519.NewKeyFromSeed(bytesRepeated(0x22, 32))
	to := ed25519.NewKeyFromSeed(bytesRepeated(0x33, 32))
	rosterProof := signTestRelayRoster(t, root, from, verifiedRelayRoster{}, now, to)
	verified := verifiedTestRelayRoster(t, rosterProof)
	roster := storedRelayRoster{verifiedRelayRoster: verified}
	requesterRoot := ed25519.NewKeyFromSeed(bytesRepeated(0x44, 32))
	current := relaypolicy.FriendDecisionHead{RequesterID: strings.Repeat("1", 64),
		RequestID: strings.Repeat("2", 64), RequestDigest: strings.Repeat("3", 64),
		RecipientID: verified.profileID, CurrentDeviceID: publicKeyID(from.Public().(ed25519.PublicKey)),
		Epoch: 1, HeadDigest: strings.Repeat("4", 64), Phase: "ACTIVE"}
	pending := current
	pending.Epoch, pending.Phase = 0, "PENDING"
	genesis := relayFriendDecisionV7Genesis{Version: 2, OriginProtocol: 7,
		Scope: relayFriendDecisionGenesisScope{LocalProfileID: current.RecipientID,
			PeerProfileID: current.RequesterID, RequestID: current.RequestID,
			RequestDigest: current.RequestDigest},
		HolderDeviceID:  current.CurrentDeviceID,
		HolderDeviceKey: base64.RawURLEncoding.EncodeToString(from.Public().(ed25519.PublicKey)),
		RosterHead:      verified.head, IssuedAtMS: now.UnixMilli(),
		ExpiresAtMS: now.Add(time.Minute).UnixMilli()}
	genesisScopeJSON, _ := json.Marshal([]string{genesis.Scope.LocalProfileID,
		genesis.Scope.PeerProfileID, genesis.Scope.RequestID, genesis.Scope.RequestDigest})
	genesisFrame, err := relayFriendDecisionV7Frame("genesis", 0, string(genesisScopeJSON),
		genesis.HolderDeviceID, genesis.HolderDeviceKey, genesis.RosterHead,
		strconv.FormatInt(genesis.IssuedAtMS, 10), strconv.FormatInt(genesis.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	genesis.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(from, genesisFrame))
	genesisJSON, _ := json.Marshal(genesis)
	if _, err := verifyFriendDecisionV7Genesis(genesisJSON, pending, roster,
		now.UnixMilli(), now.Add(time.Minute).UnixMilli()); err != nil {
		t.Fatal("typed F7 genesis rejected", err)
	}
	genesis.OriginProtocol = 6
	wrongGenesisJSON, _ := json.Marshal(genesis)
	if _, err := verifyFriendDecisionV7Genesis(wrongGenesisJSON, pending, roster,
		now.UnixMilli(), now.Add(time.Minute).UnixMilli()); err == nil {
		t.Fatal("F7 genesis accepted as historical F6")
	}
	transfer := relayFriendDecisionV7Transfer{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 6,
		Scope: relayFriendDecisionGenesisScope{LocalProfileID: current.RecipientID,
			PeerProfileID: current.RequesterID, RequestID: current.RequestID,
			RequestDigest: current.RequestDigest},
		FromEpoch: 1, ToEpoch: 2, FromDeviceID: current.CurrentDeviceID,
		ToDeviceID:  publicKeyID(to.Public().(ed25519.PublicKey)),
		ToDeviceKey: base64.RawURLEncoding.EncodeToString(to.Public().(ed25519.PublicKey)),
		RosterHead:  verified.head, Predecessor: current.HeadDigest,
		IssuedAtMS: now.UnixMilli(), ExpiresAtMS: now.Add(time.Minute).UnixMilli()}
	scopeJSON, _ := json.Marshal([]string{transfer.Scope.LocalProfileID, transfer.Scope.PeerProfileID,
		transfer.Scope.RequestID, transfer.Scope.RequestDigest})
	frame, err := relayFriendDecisionV7Frame("transfer", 6, string(scopeJSON), "1", "2",
		transfer.FromDeviceID, transfer.ToDeviceID, transfer.ToDeviceKey,
		transfer.RosterHead, transfer.Predecessor,
		strconv.FormatInt(transfer.IssuedAtMS, 10), strconv.FormatInt(transfer.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	transfer.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(from, frame))
	transferJSON, _ := json.Marshal(transfer)
	got, transferDigest, err := verifyFriendDecisionV7Transfer(transferJSON, current, roster,
		6, now.UnixMilli(), now.Add(time.Minute).UnixMilli())
	if err != nil || got.ToDeviceID != transfer.ToDeviceID {
		t.Fatal("typed transfer rejected", err)
	}
	wrong := transfer
	wrong.PredecessorProtocol = 7
	wrongJSON, _ := json.Marshal(wrong)
	if _, _, err := verifyFriendDecisionV7Transfer(wrongJSON, current, roster,
		7, now.UnixMilli(), now.Add(time.Minute).UnixMilli()); err == nil {
		t.Fatal("F6 signature accepted as F7 predecessor")
	}
	ack := relayFriendDecisionV7RequesterAck{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 6, Kind: "handoff-ack", RequestID: current.RequestID,
		RequestDigest: current.RequestDigest, IntentDigest: transferDigest,
		FromEpoch: 1, ToEpoch: 2, FromDeviceID: transfer.FromDeviceID,
		ToDeviceID: transfer.ToDeviceID, Predecessor: transfer.Predecessor,
		IssuedAtMS: now.UnixMilli()}
	frame, err = relayFriendDecisionV7AckFrame(6, ack.RequestID, ack.RequestDigest,
		ack.IntentDigest, "1", "2", ack.FromDeviceID, ack.ToDeviceID,
		ack.Predecessor, strconv.FormatInt(ack.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	ack.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(requesterRoot, frame))
	ackJSON, _ := json.Marshal(ack)
	rootKey := base64.RawURLEncoding.EncodeToString(requesterRoot.Public().(ed25519.PublicKey))
	ackDigest, err := verifyFriendDecisionV7RequesterAck(ackJSON, got, transferDigest,
		rootKey, now.UnixMilli())
	if err != nil {
		t.Fatal("typed requester ACK rejected", err)
	}
	confirm := relayFriendDecisionV7Confirmation{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 6, Scope: transfer.Scope, TransferDigest: transferDigest,
		RequesterAckDigest: ackDigest, DeviceID: transfer.ToDeviceID,
		IssuedAtMS: now.UnixMilli()}
	frame, err = relayFriendDecisionV7Frame("confirm", 6, string(scopeJSON),
		confirm.TransferDigest, confirm.RequesterAckDigest, confirm.DeviceID,
		strconv.FormatInt(confirm.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	confirm.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(to, frame))
	confirmJSON, _ := json.Marshal(confirm)
	if _, err := verifyFriendDecisionV7Confirmation(confirmJSON, got, transferDigest,
		ackDigest, now.UnixMilli()); err != nil {
		t.Fatal("typed confirmation rejected", err)
	}
	confirm.PredecessorProtocol = 7
	wrongJSON, _ = json.Marshal(confirm)
	if _, err := verifyFriendDecisionV7Confirmation(wrongJSON, got, transferDigest,
		ackDigest, now.UnixMilli()); err == nil {
		t.Fatal("changed confirmation protocol accepted")
	}
}

func TestFriendDecisionV7ClosureRequiresTypedPredecessor(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	root := ed25519.NewKeyFromSeed(bytesRepeated(0x11, 32))
	holder := ed25519.NewKeyFromSeed(bytesRepeated(0x22, 32))
	verified := verifiedTestRelayRoster(t, signTestRelayRoster(t, root, holder,
		verifiedRelayRoster{}, now))
	roster := storedRelayRoster{verifiedRelayRoster: verified}
	current := relaypolicy.FriendDecisionHead{RequesterID: strings.Repeat("1", 64),
		RequestID: strings.Repeat("2", 64), RequestDigest: strings.Repeat("3", 64),
		RecipientID: verified.profileID, CurrentDeviceID: publicKeyID(holder.Public().(ed25519.PublicKey)),
		Epoch: 1, HeadDigest: strings.Repeat("4", 64), Phase: "ACTIVE"}
	proof := relayFriendDecisionV7Closure{Version: 2, OriginProtocol: 7,
		PredecessorProtocol: 6, Scope: relayFriendDecisionGenesisScope{
			LocalProfileID: current.RecipientID, PeerProfileID: current.RequesterID,
			RequestID: current.RequestID, RequestDigest: current.RequestDigest},
		Epoch: 1, DeviceID: current.CurrentDeviceID, Predecessor: current.HeadDigest,
		IssuedAtMS: now.UnixMilli()}
	scope, _ := json.Marshal([]string{proof.Scope.LocalProfileID, proof.Scope.PeerProfileID,
		proof.Scope.RequestID, proof.Scope.RequestDigest})
	frame, err := relayFriendDecisionV7Frame("close", 6, string(scope), "1",
		proof.DeviceID, proof.Predecessor, strconv.FormatInt(proof.IssuedAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(holder, frame))
	raw, _ := json.Marshal(proof)
	if _, err := verifyFriendDecisionV7Closure(raw, current, roster, 6,
		now.UnixMilli(), now.Add(time.Minute).UnixMilli()); err != nil {
		t.Fatal("typed F7 close rejected", err)
	}
	proof.PredecessorProtocol = 7
	wrong, _ := json.Marshal(proof)
	if _, err := verifyFriendDecisionV7Closure(wrong, current, roster, 7,
		now.UnixMilli(), now.Add(time.Minute).UnixMilli()); err == nil {
		t.Fatal("F6 predecessor signature accepted under F7 frame")
	}
	current.Phase = "CLOSED"
	if _, err := verifyFriendDecisionV7Closure(raw, current, roster, 6,
		now.UnixMilli(), now.Add(time.Minute).UnixMilli()); err == nil {
		t.Fatal("closed decision accepted another close")
	}
}
