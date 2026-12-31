//go:build linux || windows

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// The exact Node requester commitment vector. This is a wire check only;
// production authority still requires the protected original request key.
func TestFriendEventFenceRequesterFrameNodeVector(t *testing.T) {
	fields := []string{"pawtalk-friends-preaccept-event-fence-requester-v1", "1",
		"2df83cec9a3d84655a42e16e0a680e8f1d032084916c54638c7e0bb049b34323",
		"0000000000000000000000000000000000000000000000000000000000000008",
		"369b6ba809393339cf8d922c2f997522ab8d1ee7f2e9fba90599f81ab9b9915e",
		"0000000000000000000000000000000000000000000000000000000000000007",
		"10ba682c8ad13513971e8b56881aab8bd702bb807796eca81932c735a94d6e6d",
		"1800000000000", "1800000010000"}
	frame, err := signatureFrame(fields...)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(frame)
	if hex.EncodeToString(sum[:]) != "01ca1f10d374c2a391c411e1a58745b54042673f9d82059938205dc16b0ac86a" {
		t.Fatal("Node/Go requester frame mismatch")
	}
	key, err := base64.RawURLEncoding.DecodeString("0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc")
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString("ROu5DaWq4S24VUDw8KItSoYQ6PoNyXn5KXD7YiIjXKL8nkXRPJm8UrnicDhXQGoYcBLLDbULefmEhDIv-v2PCA")
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(key), frame, signature) {
		t.Fatal("Node requester signature rejected")
	}
	fields[4] = "0000000000000000000000000000000000000000000000000000000000000009"
	changed, err := signatureFrame(fields...)
	if err != nil {
		t.Fatal(err)
	}
	if ed25519.Verify(ed25519.PublicKey(key), changed, signature) {
		t.Fatal("changed audience accepted")
	}
	pending := sha256.Sum256([]byte("pawtalk-friends-preaccept-event-fence-partial-receipts-v1\x00[]"))
	if hex.EncodeToString(pending[:]) != "829ec6561a66699a9de963798973e143f8431afb42df5c98f631bf941f4c5a3b" {
		t.Fatal("Node/Go pending receipts root mismatch")
	}
}
