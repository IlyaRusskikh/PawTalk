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
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pawtalk/server/internal/relaypolicy"
)

func openManagedAttachmentTestLease(t *testing.T, root string, scope relaypolicy.FriendCodeScope) (relayAttachmentTestLease, string) {
	t.Helper()
	lease := openRelayPayloadTestLease(t, root)
	t.Cleanup(func() {
		if err := lease.close(); err != nil {
			t.Error(err)
		}
	})
	directories, err := lease.openGeneration(scope)
	if err != nil {
		t.Fatal(err)
	}
	return lease, directories.attachments
}

func TestRelayAttachmentFilesPublishRetryCleanupAndRetirement(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	previous, next := relayPayloadTestScopes()
	lease := openRelayPayloadTestLease(t, data)
	t.Cleanup(func() { lease.close() })
	ciphertext := []byte{0xb3, 0xd4, 0x39, 0xa0, 0x21, 0x00}
	reservation := relayAttachmentReservation{scope: previous, id: [32]byte{1},
		size: int64(len(ciphertext)), digest: sha256.Sum256(ciphertext)}
	if err := lease.writeRelayAttachment(ctx, reservation, bytes.NewReader(ciphertext)); !errors.Is(err, errRelayPayloadUnavailable) {
		t.Fatalf("unopened generation write: %v", err)
	}
	dirs, err := lease.openGeneration(previous)
	if err != nil {
		t.Fatal(err)
	}
	name := hex.EncodeToString(reservation.id[:])
	final, staging := filepath.Join(dirs.attachments, name), filepath.Join(dirs.attachments, "part-"+name)
	wrongScope := reservation
	wrongScope.scope = next
	if err := lease.writeRelayAttachment(ctx, wrongScope, bytes.NewReader(ciphertext)); !errors.Is(err, errRelayPayloadUnavailable) {
		t.Fatalf("foreign generation write: %v", err)
	}

	for _, bad := range [][]byte{
		ciphertext[:len(ciphertext)-1],
		append(append([]byte(nil), ciphertext...), 0x11),
		bytes.Repeat([]byte{0x01}, len(ciphertext)),
	} {
		input := bytes.NewReader(bad)
		if err := lease.writeRelayAttachment(ctx, reservation, input); !errors.Is(err, errRelayAttachmentCiphertext) {
			t.Fatalf("bad ciphertext accepted: %v", err)
		}
		expectNoRelayPayloadTestPath(t, final)
		info, err := os.Stat(staging)
		if err != nil || info.Size() > reservation.size {
			t.Fatalf("staging exceeded reservation: %v", err)
		}
	}

	// Simulate a prior process that linked a verified final entry and stopped
	// before unlinking the staging entry and confirming the operation.
	if err := os.WriteFile(staging, ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(staging, final); err != nil {
		t.Fatal(err)
	}
	lease = renewRelayPayloadTestLease(t, lease, data)
	dirs, err = lease.openGeneration(previous)
	if err != nil {
		t.Fatal(err)
	}
	final, staging = filepath.Join(dirs.attachments, name), filepath.Join(dirs.attachments, "part-"+name)
	unused := bytes.NewReader(ciphertext)
	if err := lease.writeRelayAttachment(ctx, reservation, unused); err != nil || unused.Len() != len(ciphertext) {
		t.Fatalf("published retry consumed input or failed: %v", err)
	}
	expectNoRelayPayloadTestPath(t, staging)
	consume := func(input io.Reader) error {
		actual, err := io.ReadAll(input)
		if err != nil || !bytes.Equal(actual, ciphertext) {
			t.Fatalf("verified ciphertext read: %x, %v", actual, err)
		}
		return nil
	}
	if err := lease.readRelayAttachment(ctx, reservation, consume); err != nil {
		t.Fatal(err)
	}
	incompatible := reservation
	incompatible.digest = sha256.Sum256([]byte("different bytes"))
	if err := lease.writeRelayAttachment(ctx, incompatible, bytes.NewReader(ciphertext)); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("incompatible reservation replaced object: %v", err)
	}
	if err := lease.readRelayAttachment(ctx, incompatible, func(io.Reader) error {
		t.Fatal("unverified contents exposed")
		return nil
	}); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("incompatible reservation read: %v", err)
	}
	if err := lease.removeRelayAttachment(ctx, incompatible); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("incompatible reservation removed object: %v", err)
	}
	if err := lease.removeRelayAttachment(ctx, wrongScope); !errors.Is(err, errRelayPayloadUnavailable) {
		t.Fatalf("foreign generation cleanup: %v", err)
	}
	for range 2 {
		if err := lease.removeRelayAttachment(ctx, reservation); err != nil {
			t.Fatal(err)
		}
	}
	expectNoRelayPayloadTestPath(t, final)
	if err := lease.writeRelayAttachment(ctx, reservation, bytes.NewReader(ciphertext)); err != nil {
		t.Fatal(err)
	}
	lease = renewRelayPayloadTestLease(t, lease, data)
	if err := lease.retireGeneration(previous, next); err != nil {
		t.Fatal(err)
	}
	if _, err := lease.openGeneration(previous); !errors.Is(err, errRelayGenerationRetired) {
		t.Fatalf("retired generation reopened: %v", err)
	}
	if _, err := lease.openGeneration(next); err != nil {
		t.Fatal(err)
	}
	if err := lease.readRelayAttachment(ctx, reservation, consume); !errors.Is(err, errRelayPayloadUnavailable) {
		t.Fatalf("retired bytes read: %v", err)
	}
	if err := lease.readRelayAttachment(ctx, wrongScope, consume); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old bytes appeared in new generation: %v", err)
	}
}

func TestRelayAttachmentFilesResumePublicationAdoptsEarlierLink(t *testing.T) {
	ctx := t.Context()
	scope, _ := relayPayloadTestScopes()
	root := t.TempDir()
	lease, directory := openManagedAttachmentTestLease(t, root, scope)
	data := []byte{0xf0, 0xa2, 0x24, 0x00}
	reservation := relayAttachmentReservation{scope: scope, id: sha256.Sum256([]byte("interrupted publication")),
		size: int64(len(data)), digest: sha256.Sum256(data)}
	if err := lease.(relayAttachmentResumableStore).writeRelayAttachmentChunk(ctx, reservation, 0, reservation.size, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	name := hex.EncodeToString(reservation.id[:])
	final, staging := filepath.Join(directory, name), filepath.Join(directory, "part-"+name)
	// The first publisher linked the file but did not complete cleanup.
	if err := os.Link(staging, final); err != nil {
		t.Fatal(err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	lease, _ = openManagedAttachmentTestLease(t, root, scope)
	if err := lease.(relayAttachmentResumableStore).publishRelayAttachmentStage(ctx, reservation); err != nil {
		t.Fatalf("resume did not adopt the earlier link: %v", err)
	}
	expectNoRelayPayloadTestPath(t, staging)
	expectRelayPayloadTestFile(t, final, string(data))
}

func TestRelayAttachmentFilesUsePinnedDirectoryAndRefuseSymlinks(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	scope, _ := relayPayloadTestScopes()
	lease := openRelayPayloadTestLease(t, data)
	t.Cleanup(func() { lease.close() })
	dirs, err := lease.openGeneration(scope)
	if err != nil {
		t.Fatal(err)
	}
	reservation := relayAttachmentReservation{scope: scope, id: [32]byte{2}, size: 1, digest: sha256.Sum256([]byte{0x9f})}
	name := hex.EncodeToString(reservation.id[:])
	sentinel := filepath.Join(data, "community-sentinel")
	writeRelayPayloadTestFile(t, sentinel, "Community")
	if err := os.Symlink(sentinel, filepath.Join(dirs.attachments, name)); err != nil {
		t.Fatal(err)
	}
	if err := lease.writeRelayAttachment(ctx, reservation, bytes.NewReader([]byte{0x9f})); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlink treated as an absent destination: %v", err)
	}
	if err := lease.removeRelayAttachment(ctx, reservation); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlink treated as a removable attachment: %v", err)
	}
	expectRelayPayloadTestFile(t, sentinel, "Community")
	if err := os.Remove(filepath.Join(dirs.attachments, name)); err != nil {
		t.Fatal(err)
	}
	visible := filepath.Join(relayPayloadTestScopePath(data, scope), "active", "attachments")
	if err := os.Rename(visible, visible+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(visible, 0700); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := lease.writeRelayAttachment(cancelled, reservation, bytes.NewReader([]byte{0x9f})); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled write: %v", err)
	}
	if err := lease.writeRelayAttachment(ctx, reservation, bytes.NewReader([]byte{0x9f})); err != nil {
		t.Fatal(err)
	}
	expectNoRelayPayloadTestPath(t, filepath.Join(visible, name))
	expectRelayPayloadTestFile(t, filepath.Join(visible+"-moved", name), string([]byte{0x9f}))
}

func TestRelayAttachmentFilesAllowIndependentEffectsDuringVerifiedRead(t *testing.T) {
	ctx := context.Background()
	lease := openRelayPayloadTestLease(t, t.TempDir())
	t.Cleanup(func() { lease.close() })
	scope, _ := relayPayloadTestScopes()
	if _, err := lease.openGeneration(scope); err != nil {
		t.Fatal(err)
	}
	ciphertext := []byte{0xea}
	first := relayAttachmentReservation{scope: scope, id: [32]byte{1}, size: 1, digest: sha256.Sum256(ciphertext)}
	second := first
	second.id[0] = 2
	if err := lease.writeRelayAttachment(ctx, first, bytes.NewReader(ciphertext)); err != nil {
		t.Fatal(err)
	}
	reading := make(chan struct{})
	resume := make(chan struct{})
	readDone := make(chan error, 1)
	timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	go func() {
		readDone <- lease.readRelayAttachment(timeout, first, func(input io.Reader) error {
			close(reading)
			select {
			case <-resume:
			case <-timeout.Done():
				return timeout.Err()
			}
			_, err := io.Copy(io.Discard, input)
			return err
		})
	}()
	select {
	case <-reading:
	case err := <-readDone:
		t.Fatalf("verified read did not start: %v", err)
	case <-timeout.Done():
		t.Fatal("verified read did not start before deadline")
	}
	defer func() {
		close(resume)
		if err := <-readDone; err != nil {
			t.Error(err)
		}
	}()
	writeDone := make(chan error, 1)
	go func() { writeDone <- lease.writeRelayAttachment(timeout, second, bytes.NewReader(ciphertext)) }()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-timeout.Done():
		t.Fatal("unrelated attachment write waited for the first read")
	}
}
