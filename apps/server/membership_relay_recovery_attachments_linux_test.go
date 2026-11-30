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
		return verifyRecoveredRelayPayload(t.Context(), root, scope, bytes.NewReader(raw), func(_ []relayAttachmentCheckpointEntry) error {
			if again, err := acquireRelayPayloadLease(root); !errors.Is(err, errRelayPayloadBusy) {
				if again != nil {
					_ = again.close()
				}
				t.Fatalf("payload lease not held during membership callback: %v", err)
			}
			return nil
		})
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
	noDatabase := func([]relayAttachmentCheckpointEntry) error { return nil }
	if err := verifyRecoveredRelayPayload(t.Context(), root, scope, strings.NewReader("[ ]"), noDatabase); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("noncanonical manifest accepted: %v", err)
	}
	if err := verifyRecoveredRelayPayload(t.Context(), root, scope, strings.NewReader("[]"), noDatabase); err != nil {
		t.Fatalf("empty active generation refused: %v", err)
	}
}

func TestRecoveredRelayRoomRejectsAFileSetThatDoesNotMatchTheLedger(t *testing.T) {
	fixture, mailbox, request, staging, _ := testRelayAttachmentCheckpoint(t)
	ctx := t.Context()
	body := []byte("published Relay ciphertext")
	reserved := reserveTestCheckpointAttachment(t, fixture, mailbox, body)
	if _, err := mailbox.upload(ctx, fixture.binding, fixture.senderToken, reserved.ID, int64(len(body)),
		attachmentTestBody(bytes.NewReader(body))); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := mailbox.gate.produceSQLiteCheckpoint(ctx, staging, request)
	if err != nil {
		t.Fatal(err)
	}
	lease := mailbox.files.(*relayPayloadLease)
	root := lease.data.Name()
	restored := filepath.Join(root, membershipDatabaseFile)
	if _, err := mailbox.gate.authority.db.ExecContext(ctx, "VACUUM INTO ?", restored); err != nil {
		t.Fatal(err)
	}
	name, err := relayPayloadScopeName(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, relayPayloadDirectory, name, "active", "attachments")
	archived := filepath.Join(staging.Name(), request.OperationID, relaySQLiteCheckpointFile)
	digest := sha256.Sum256(body)
	entry := relayAttachmentCheckpointEntry{ID: hex.EncodeToString(reserved.ID[:]), Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:])}
	verify := func(entries []relayAttachmentCheckpointEntry) error {
		raw, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		return verifyRecoveredRelayRoom(ctx, root, archived, fixture.scope, request.Head, checkpoint.SHA256, bytes.NewReader(raw))
	}
	if err := verify([]relayAttachmentCheckpointEntry{entry}); err != nil {
		t.Fatalf("matching SQLite ledger and file did not verify: %v", err)
	}
	if err := os.Remove(filepath.Join(directory, entry.ID)); err != nil {
		t.Fatal(err)
	}
	// The empty advertised manifest matches the candidate files. The verified
	// SQLite ledger still requires the published object and must reject it.
	if err := verify([]relayAttachmentCheckpointEntry{}); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("matching files and manifest bypassed the SQLite ledger: %v", err)
	}
	if _, err := mailbox.gate.authority.db.ExecContext(ctx, `UPDATE relay_attachments SET state=? WHERE object_id=?`,
		relaypolicy.AttachmentReleased, reserved.ID[:]); err != nil {
		t.Fatal(err)
	}
	request.OperationID = strings.Repeat("b", 32)
	checkpoint, err = mailbox.gate.produceSQLiteCheckpoint(ctx, staging, request)
	if err != nil {
		t.Fatal(err)
	}
	archived = filepath.Join(staging.Name(), request.OperationID, relaySQLiteCheckpointFile)
	if err := os.Remove(restored); err != nil {
		t.Fatal(err)
	}
	if _, err := mailbox.gate.authority.db.ExecContext(ctx, "VACUUM INTO ?", restored); err != nil {
		t.Fatal(err)
	}
	if err := verify([]relayAttachmentCheckpointEntry{}); err != nil {
		t.Fatalf("empty inventory with a matching released record did not verify: %v", err)
	}
}
