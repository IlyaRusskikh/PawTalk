package main

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestTemporarySiblingReactivationDesktopGoldenSignature(t *testing.T) {
	var golden struct {
		Room                                                           relaypolicy.FriendCodeScope
		Predecessor, Digest, ProfileID, DeviceID, PublicKey, Signature string
	}
	raw, err := os.ReadFile(filepath.Join("..", "client", "windows", "tests", "friends-temporary-sibling-reactivation.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	key, keyErr := decodeFixed(golden.PublicKey, ed25519.PublicKeySize)
	sig, sigErr := decodeFixed(golden.Signature, ed25519.SignatureSize)
	device := relayDirectRoutePairDevice{ProfileID: golden.ProfileID, DeviceID: golden.DeviceID}
	frame, err := temporarySiblingReactivationVoteFrame(golden.Predecessor, golden.Digest, golden.Room, device)
	if err != nil || keyErr != nil || sigErr != nil || publicKeyID(key) != device.DeviceID || !ed25519.Verify(key, frame, sig) {
		t.Fatal("Go rejected the exact desktop reactivation vote")
	}
	foreign, err := temporarySiblingReactivationVoteFrame(golden.Digest, golden.Predecessor, golden.Room, device)
	if err != nil || ed25519.Verify(key, foreign, sig) {
		t.Fatal("the desktop vote validated for a different predecessor and offer")
	}
}
