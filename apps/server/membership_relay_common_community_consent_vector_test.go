//go:build linux || windows

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestSharedCommunityConsentWireVectors(t *testing.T) {
	friend := ed25519.NewKeyFromSeed([]byte(strings.Repeat("\x11", 32)))
	community := ed25519.NewKeyFromSeed([]byte(strings.Repeat("\x22", 32)))
	for _, state := range []string{"active", "revoked"} {
		want := map[string][2]string{
			"active": {"72d9b40c4ad4747687e9990003b0704aad898a89d47259a9e0115bc3758d671f", "c7bde41c376a0d7ef2111ce7154bfa4ebd004f50626da3584d5f2d1b09cbfad7"},
			"revoked": {"46232dbb26de7929ce686dfb771f60e0f61435a24257ebe28aeaa99f10b4ce0c", "8387e6c5aaee163ab94c4df955ce7ef529e1af133ecdf09468bfd280fadbda40"},
		}[state]
		action := relaySharedCommunityConsentAction{Version: 1,
			ServerID: strings.Repeat("1", 32), CutoverDigest: strings.Repeat("2", 64),
			RelayID: strings.Repeat("3", 64), GenerationID: strings.Repeat("4", 64),
			OwnerFriendsProfileID: strings.Repeat("5", 64), PeerFriendsProfileID: strings.Repeat("6", 64),
			FriendsDeviceID: strings.Repeat("7", 64), FriendsRosterHead: strings.Repeat("8", 64),
			CommunityProfileID: strings.Repeat("9", 64), Purpose: relaySharedCommunityPurpose,
			State: state, IssuedAtMS: 1800000000000, ExpiresAtMS: 1800000060000}
		if state == "active" {
			action.Revision = 1
			action.CommunityDeviceID = strings.Repeat("a", 64)
			action.GrantID = "grant-01"
		} else {
			action.Revision = 2
		}
		frame, err := action.frame()
		if err != nil {
			t.Fatal(err)
		}
		action.FriendsSignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(friend, frame))
		if state == "active" {
			action.CommunitySignature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(community, frame))
		}
		digest, err := action.digest()
		if err != nil {
			t.Fatal(err)
		}
		frameHash := sha256.Sum256(frame)
		if hex.EncodeToString(frameHash[:]) != want[0] || digest != want[1] {
			t.Fatalf("%s wire drift: frame %x action %s", state, frameHash, digest)
		}
	}
}
