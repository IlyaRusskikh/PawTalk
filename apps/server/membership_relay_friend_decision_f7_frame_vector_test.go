//go:build linux || windows

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// Client v7 transfer from a typed historical F6 head. This pins the wire
// without enabling protocol 7 in the production F5/F6 decision verifier.
func TestFriendDecisionF7TransferFrameClientVector(t *testing.T) {
	scope := `["0000000000000000000000000000000000000000000000000000000000000001",` +
		`"0000000000000000000000000000000000000000000000000000000000000002",` +
		`"0000000000000000000000000000000000000000000000000000000000000003",` +
		`"0000000000000000000000000000000000000000000000000000000000000004"]`
	parts := []string{"pawtalk-friends-preaccept-decision-v2", "transfer", "2", "7", "6", scope,
		"1", "2", "0000000000000000000000000000000000000000000000000000000000000005",
		"0000000000000000000000000000000000000000000000000000000000000006",
		"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4",
		"0000000000000000000000000000000000000000000000000000000000000007",
		"0000000000000000000000000000000000000000000000000000000000000008",
		"1800000000000", "1800000010000"}
	frame, err := signatureFrame(parts...)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(frame)
	if hex.EncodeToString(sum[:]) != "b8bd029a9ca36463b96061acf13baabb979aa348f30a4f8f72342ed5d549ac33" {
		t.Fatal("Client/Go F7 decision frame mismatch")
	}
	key, err := base64.RawURLEncoding.DecodeString("F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4")
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString("4onwFQay2-1WTmZNtRjlqB4Moy9GUkozy1LEIOnxQ4Rp8ce00VQjetvUEMX6YwHHyfrsbG42BUl6RjwvQgN4BA")
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(key), frame, signature) {
		t.Fatal("Client v7 signature rejected")
	}
	parts[4] = "7"
	changed, err := signatureFrame(parts...)
	if err != nil {
		t.Fatal(err)
	}
	if ed25519.Verify(ed25519.PublicKey(key), changed, signature) {
		t.Fatal("foreign predecessor protocol accepted")
	}
	if _, err := relayFriendDecisionSignatureFrame(7, "transfer", scope); err == nil {
		t.Fatal("legacy F5/F6 verifier opened protocol 7")
	}
}
