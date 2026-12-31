package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestRelayFriendDecisionV7FrameTypedHistoricalPredecessor(t *testing.T) {
	scope := `["0000000000000000000000000000000000000000000000000000000000000001",` +
		`"0000000000000000000000000000000000000000000000000000000000000002",` +
		`"0000000000000000000000000000000000000000000000000000000000000003",` +
		`"0000000000000000000000000000000000000000000000000000000000000004"]`
	fields := []string{scope, "1", "2",
		"0000000000000000000000000000000000000000000000000000000000000005",
		"0000000000000000000000000000000000000000000000000000000000000006",
		"F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4",
		"0000000000000000000000000000000000000000000000000000000000000007",
		"0000000000000000000000000000000000000000000000000000000000000008",
		"1800000000000", "1800000010000"}
	frame, err := relayFriendDecisionV7Frame("transfer", 6, fields...)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(frame)
	if hex.EncodeToString(sum[:]) != "b8bd029a9ca36463b96061acf13baabb979aa348f30a4f8f72342ed5d549ac33" {
		t.Fatal("Client/Go typed F7 transfer mismatch")
	}
	key, _ := base64.RawURLEncoding.DecodeString("F8t5-ytBIPKx7GXkGY1uCLKOgT_rAeSkAIObheGAgM4")
	signature, _ := base64.RawURLEncoding.DecodeString("4onwFQay2-1WTmZNtRjlqB4Moy9GUkozy1LEIOnxQ4Rp8ce00VQjetvUEMX6YwHHyfrsbG42BUl6RjwvQgN4BA")
	if !ed25519.Verify(key, frame, signature) {
		t.Fatal("typed F7 signature rejected")
	}
	changed, err := relayFriendDecisionV7Frame("transfer", 7, fields...)
	if err != nil || ed25519.Verify(key, changed, signature) {
		t.Fatal("changed predecessor accepted", err)
	}
	if _, err := relayFriendDecisionV7Frame("genesis", 6, fields...); err == nil {
		t.Fatal("genesis predecessor accepted")
	}
	if _, err := relayFriendDecisionV7Frame("transfer", 5, fields...); err == nil {
		t.Fatal("legacy predecessor accepted")
	}
	if _, err := relayFriendDecisionSignatureFrame(7, "transfer", fields...); err == nil {
		t.Fatal("F6 frame accepted protocol7")
	}
}
