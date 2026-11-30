package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRecoveredRelayAttachmentsMatchExactGeneration(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	lease, err := acquireRelayPayloadLease(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.close() })
	_, err = lease.openGeneration(scope)
	if err != nil {
		t.Fatal(err)
	}
	name, err := relayPayloadScopeName(scope)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, relayPayloadDirectory, name, "active", "attachments")
	body := []byte("synthetic ciphertext")
	digest := sha256.Sum256(body)
	entry := relayAttachmentCheckpointEntry{ID: strings.Repeat("c", 64), Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:])}
	raw, err := json.Marshal([]relayAttachmentCheckpointEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, entry.ID)
	if err := os.WriteFile(filename, body, 0600); err != nil {
		t.Fatal(err)
	}
	verify := func() error {
		return verifyRecoveredRelayAttachments(t.Context(), root, scope, bytes.NewReader(raw))
	}
	if err := verify(); !errors.Is(err, errRelayPayloadBusy) {
		t.Fatalf("live volume was accepted: %v", err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	if err := verify(); err != nil {
		t.Fatalf("exact attachments refused: %v", err)
	}
	if err := os.WriteFile(filename, bytes.Repeat([]byte{'x'}, len(body)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify(); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("same-size changed attachment accepted: %v", err)
	}
	if err := os.WriteFile(filename, body, 0600); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(directory, "part-"+entry.ID)
	if err := os.WriteFile(extra, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify(); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("unlisted staging file accepted: %v", err)
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filename); err != nil {
		t.Fatal(err)
	}
	if err := verify(); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("missing attachment accepted: %v", err)
	}
	if err := verifyRecoveredRelayAttachments(t.Context(), root, scope, strings.NewReader("[ ]")); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("noncanonical manifest accepted: %v", err)
	}
	if err := verifyRecoveredRelayAttachments(t.Context(), root, scope, strings.NewReader("[]")); err != nil {
		t.Fatalf("empty active generation refused: %v", err)
	}
}
