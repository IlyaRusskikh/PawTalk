//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func testRelayAttachmentCheckpoint(t *testing.T) (*managedAttachmentTestFixture, *relayAttachmentMailbox, relaySQLiteCheckpointRequest, *os.Root, string) {
	t.Helper()
	fixture := newManagedAttachmentTestFixture(t, t.Context())
	lease, directory := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: 64, MaxReservedBytes: 128, MaxReservations: 2,
		MaxRetainedReservations: 8, MaxSenderReservedBytes: 128, MaxSenderReservations: 2, MaxSenderRetained: 8, MaxTTL: time.Minute}
	mailbox, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute, limits)
	if err != nil {
		t.Fatal(err)
	}
	request := relaySQLiteCheckpointRequest{Binding: fixture.gate.runtime.hostBinding(fixture.gate.project),
		OperationID: strings.Repeat("a", 32), StateBinding: strings.Repeat("c", 64)}
	if err := fixture.gate.authorityTransaction(t.Context(), func(ctx context.Context, tx *sql.Tx) error {
		request.Head, err = fixture.gate.authority.current(ctx, tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	staging, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = staging.Close() })
	return fixture, mailbox, request, staging, directory
}

func reserveTestCheckpointAttachment(t *testing.T, fixture *managedAttachmentTestFixture,
	mailbox *relayAttachmentMailbox, body []byte) relaypolicy.AttachmentReservation {
	t.Helper()
	permission := fixture.permission
	record, err := mailbox.reserve(t.Context(), fixture.binding, fixture.senderToken, relayAttachmentSubmission{
		RequestID: sha256.Sum256(body), RecipientID: permission.RecipientID, RecipientDeviceID: permission.RecipientDeviceID,
		EnvelopeID: strings.Repeat("b", 64), ExpiresAt: fixture.now.Add(10 * time.Second),
		CiphertextBytes: int64(len(body)), CiphertextDigest: sha256.Sum256(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestRelayAttachmentCheckpointCopiesAndAuthenticatesPinnedCiphertext(t *testing.T) {
	fixture, mailbox, request, staging, directory := testRelayAttachmentCheckpoint(t)
	ctx := t.Context()
	body := []byte("synthetic checkpoint ciphertext")
	record := reserveTestCheckpointAttachment(t, fixture, mailbox, body)
	if _, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("staged a pending reservation: %v", err)
	}
	if _, err := mailbox.upload(ctx, fixture.binding, fixture.senderToken, record.ID, int64(len(body)), attachmentTestBody(bytes.NewReader(body))); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(record.ID[:])
	checkpoint, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request)
	if err != nil || len(checkpoint.Files) != 1 || checkpoint.Files[0].ID != id {
		t.Fatalf("checkpoint missing exact published object: %+v, %v", checkpoint, err)
	}
	if _, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request); !errors.Is(err, os.ErrExist) {
		t.Fatalf("reused staging directory: %v", err)
	}
	if err := verifyRelayAttachmentCheckpoint(ctx, staging, request, checkpoint, fixture.gate.secret); err != nil {
		t.Fatal(err)
	}
	leaf := "attachments-" + request.OperationID
	extra := filepath.Join(leaf, "unexpected-entry")
	if err := staging.WriteFile(extra, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelayAttachmentCheckpoint(ctx, staging, request, checkpoint, fixture.gate.secret); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("extra staged entry accepted: %v", err)
	}
	if err := staging.Remove(extra); err != nil {
		t.Fatal(err)
	}
	bad := checkpoint
	bad.Files = append([]relayAttachmentCheckpointEntry(nil), checkpoint.Files...)
	bad.Files[0].Size++
	if err := verifyRelayAttachmentCheckpoint(ctx, staging, request, bad, fixture.gate.secret); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("tampered manifest accepted: %v", err)
	}
	staged := filepath.Join(leaf, id)
	if err := staging.WriteFile(staged, bytes.Repeat([]byte("x"), len(body)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyRelayAttachmentCheckpoint(ctx, staging, request, checkpoint, fixture.gate.secret); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("tampered staged bytes accepted: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, id), bytes.Repeat([]byte("x"), len(body)), 0600); err != nil {
		t.Fatal(err)
	}
	request.OperationID = strings.Repeat("d", 32)
	if _, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("tampered live ciphertext accepted: %v", err)
	}
	if _, err := staging.Stat("attachments-" + request.OperationID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed operation left staging data: %v", err)
	}
	if err := os.Remove(filepath.Join(directory, id)); err != nil {
		t.Fatal(err)
	}
	if _, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
		t.Fatalf("published ledger record without its file accepted: %v", err)
	}
}

func TestRelayAttachmentCheckpointRejectsExtraPhysicalNamesAndUnavailableHost(t *testing.T) {
	fixture, mailbox, request, staging, directory := testRelayAttachmentCheckpoint(t)
	ctx := t.Context()
	for _, name := range []string{strings.Repeat("e", 64), "part-" + strings.Repeat("f", 64)} {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte("synthetic orphan"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
			t.Fatalf("extra physical entry accepted: %v", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	fixture.hostAvailable = false
	if _, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("missing Host Anchor accepted: %v", err)
	}
	fixture.hostAvailable = true
	checkpoint, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request)
	if err != nil || len(checkpoint.Files) != 0 {
		t.Fatalf("empty pinned generation did not recover: %v", err)
	}
	if err := verifyRelayAttachmentCheckpoint(ctx, staging, request, checkpoint, fixture.gate.secret); err != nil {
		t.Fatal(err)
	}
}

func TestRelayAttachmentCheckpointWaitsForObjectEffectsBeforeTakingWriterFence(t *testing.T) {
	fixture, mailbox, request, staging, _ := testRelayAttachmentCheckpoint(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	last := [32]byte{63}
	checkpointDone := make(chan error, 1)
	if err := mailbox.withObject(ctx, last, func() error {
		go func() {
			_, err := mailbox.produceAttachmentCheckpoint(ctx, staging, request)
			checkpointDone <- err
		}()
		// Observe the checkpoint's first held stripe before trying the writer
		// that an in-flight upload or delete needs to finish its SQL phase.
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for len(mailbox.effects[0]) == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-tick.C:
			}
		}
		return fixture.gate.withCurrent(ctx, func(context.Context, *sql.Tx) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-checkpointDone; err != nil {
		t.Fatal(err)
	}
}
