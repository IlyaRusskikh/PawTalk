//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayAttachmentFilesResumeOnPinnedPlatform(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("b", 64), GenerationID: strings.Repeat("2", 64)}
	ciphertext := []byte{0x8b, 0x01, 0xec, 0xad, 0xbb, 0x02, 0x07, 0x36}
	reservation := relayAttachmentReservation{scope: scope, id: sha256.Sum256([]byte("resumable attachment")),
		size: int64(len(ciphertext)), digest: sha256.Sum256(ciphertext)}
	lease, directory := openManagedAttachmentTestLease(t, root, scope)
	resumable := lease.(relayAttachmentResumableStore)
	name := hex.EncodeToString(reservation.id[:])
	final := filepath.Join(directory, name)
	stage := filepath.Join(directory, "part-"+name)
	assertMissing := func(path string) {
		t.Helper()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be absent: %v", filepath.Base(path), err)
		}
	}

	const offset = 3
	part := bytes.NewReader(ciphertext[offset:])
	if err := resumable.writeRelayAttachmentChunk(ctx, reservation, offset, int64(part.Len()), part); err == nil || part.Len() != len(ciphertext)-offset {
		t.Fatalf("missing committed prefix consumed a chunk: %v", err)
	}
	assertMissing(stage)
	if err := resumable.writeRelayAttachmentChunk(ctx, reservation, 0, offset, bytes.NewReader(ciphertext[:offset])); err != nil {
		t.Fatal(err)
	}
	if err := resumable.publishRelayAttachmentStage(ctx, reservation); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("published a prefix instead of the complete ciphertext: %v", err)
	}
	assertMissing(final)
	shortPrefix := bytes.NewReader(ciphertext[offset+1:])
	if err := resumable.writeRelayAttachmentChunk(ctx, reservation, offset+1, int64(shortPrefix.Len()), shortPrefix); !errors.Is(err, errRelayAttachmentCiphertext) || shortPrefix.Len() != len(ciphertext)-offset-1 {
		t.Fatalf("short committed prefix consumed a chunk: %v", err)
	}

	// Both an incomplete copy and a complete copy followed by extra input
	// leave writes beyond the committed offset. Neither changes that prefix.
	for _, bad := range [][]byte{{0x55}, bytes.Repeat([]byte{0x66}, len(ciphertext)-offset+1)} {
		if err := resumable.writeRelayAttachmentChunk(ctx, reservation, offset, reservation.size-offset, bytes.NewReader(bad)); !errors.Is(err, errRelayAttachmentCiphertext) {
			t.Fatalf("wrong length reached a completed chunk: %v", err)
		}
		partial, err := os.ReadFile(stage)
		if err != nil || len(partial) <= offset || len(partial) > len(ciphertext) || !bytes.Equal(partial[:offset], ciphertext[:offset]) {
			t.Fatalf("partial write changed the committed prefix or exceeded the reservation: %x, %v", partial, err)
		}
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	lease, _ = openManagedAttachmentTestLease(t, root, scope)
	resumable = lease.(relayAttachmentResumableStore)
	if err := resumable.writeRelayAttachmentChunk(ctx, reservation, offset, reservation.size-offset, bytes.NewReader(ciphertext[offset:])); err != nil {
		t.Fatalf("resume did not reconcile the tail: %v", err)
	}
	wrongDigest := reservation
	wrongDigest.digest[0] ^= 0xff
	if err := resumable.publishRelayAttachmentStage(ctx, wrongDigest); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("published invalid digest: %v", err)
	}
	assertMissing(final)
	if err := resumable.publishRelayAttachmentStage(ctx, reservation); err != nil {
		t.Fatal(err)
	}
	if err := resumable.publishRelayAttachmentStage(ctx, reservation); err != nil {
		t.Fatalf("publication retry did not adopt the final file: %v", err)
	}
	assertMissing(stage)
	if err := resumable.writeRelayAttachmentChunk(ctx, reservation, 0, offset, bytes.NewReader(ciphertext)); err == nil {
		t.Fatal("chunk reached an already published object")
	}
	if err := lease.readRelayAttachment(ctx, reservation, func(reader io.Reader) error {
		published, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(published, ciphertext) {
			t.Fatalf("final ciphertext = %x, %v", published, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	linked := reservation
	linked.id = sha256.Sum256([]byte("linked staging file"))
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, filepath.Join(directory, "part-"+hex.EncodeToString(linked.id[:]))); err != nil {
		t.Fatal(err)
	}
	if err := resumable.writeRelayAttachmentChunk(ctx, linked, 0, offset, bytes.NewReader(ciphertext[:offset])); err == nil {
		t.Fatal("chunk opened a staging hard link")
	}
	actual, err := os.ReadFile(outside)
	if err != nil || !bytes.Equal(actual, ciphertext) {
		t.Fatalf("linked file was modified: %x, %v", actual, err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := resumable.writeRelayAttachmentChunk(cancelled, linked, 0, offset, bytes.NewReader(ciphertext[:offset])); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request attempted a write: %v", err)
	}
}
