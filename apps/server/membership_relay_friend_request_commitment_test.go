package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayFriendRequestCommitmentBindsExactOpaqueReservation(t *testing.T) {
	root := ed25519.NewKeyFromSeed([]byte(strings.Repeat("a", 32)))
	public := base64.RawURLEncoding.EncodeToString(root.Public().(ed25519.PublicKey))
	profileFrame, err := signatureFrame("pawtalk-friends-profile-id-v1", public)
	if err != nil {
		t.Fatal(err)
	}
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("1", 64), GenerationID: strings.Repeat("2", 64)}
	proof := relayFriendRequestCommitment{Version: 1, RelayID: scope.RelayID, GenerationID: scope.GenerationID,
		RequestID: strings.Repeat("3", 64), RequestDigest: strings.Repeat("4", 64),
		RequesterID: publicKeyID(profileFrame), RequesterRoot: public,
		RecipientID: strings.Repeat("5", 64), RecipientDeviceID: strings.Repeat("6", 64),
		ExpiresAtMS: 123456789}
	frame, err := signatureFrame("pawtalk-friends-preaccept-request-commitment-v1",
		proof.RelayID, proof.GenerationID, proof.RequestID, proof.RequestDigest,
		proof.RequesterID, proof.RequesterRoot, proof.RecipientID, proof.RecipientDeviceID,
		strconv.FormatInt(proof.ExpiresAtMS, 10))
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(root, frame))
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := verifyRelayFriendRequestCommitment(raw, scope, proof.RequesterID,
		proof.RecipientID, proof.RecipientDeviceID, proof.RequestID, proof.ExpiresAtMS)
	if err != nil || len(digest) != 64 {
		t.Fatalf("valid signed commitment denied: %v", err)
	}
	for _, changed := range []relayFriendRequestCommitment{
		func() relayFriendRequestCommitment {
			copy := proof
			copy.RequestDigest = strings.Repeat("7", 64)
			return copy
		}(),
		func() relayFriendRequestCommitment {
			copy := proof
			copy.RecipientDeviceID = strings.Repeat("8", 64)
			return copy
		}(),
		func() relayFriendRequestCommitment { copy := proof; copy.ExpiresAtMS++; return copy }(),
	} {
		bad, _ := json.Marshal(changed)
		if _, _, err := verifyRelayFriendRequestCommitment(bad, scope, proof.RequesterID,
			proof.RecipientID, proof.RecipientDeviceID, proof.RequestID, proof.ExpiresAtMS); err == nil {
			t.Fatal("altered commitment accepted")
		}
	}
	duplicated := strings.Replace(string(raw), `"requestId":`, `"requestId":"`+proof.RequestID+`","requestId":`, 1)
	if _, _, err := verifyRelayFriendRequestCommitment([]byte(duplicated), scope, proof.RequesterID,
		proof.RecipientID, proof.RecipientDeviceID, proof.RequestID, proof.ExpiresAtMS); err == nil {
		t.Fatal("duplicate security field accepted")
	}
}
