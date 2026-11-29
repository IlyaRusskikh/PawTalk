package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

func openTestWindowsRelayAttachments(t *testing.T, directory string, scope relaypolicy.FriendCodeScope) *windowsRelayAttachmentLease {
	t.Helper()
	path, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := openWindowsRelayAttachmentLease(scope, handle)
	if err := errors.Join(err, windows.CloseHandle(handle)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lease.close(); err != nil {
			t.Error(err)
		}
	})
	return lease
}

func openManagedAttachmentTestLease(t *testing.T, directory string, scope relaypolicy.FriendCodeScope) (relayAttachmentTestLease, string) {
	t.Helper()
	return openTestWindowsRelayAttachments(t, directory, scope), directory
}

func TestWindowsRelayAttachmentFilesPublishRetryAndCleanup(t *testing.T) {
	ctx := t.Context()
	directory := t.TempDir()
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("1", 64)}
	lease := openTestWindowsRelayAttachments(t, directory, scope)
	ciphertext := "synthetic encrypted attachment"
	reservation := relayAttachmentReservation{scope: scope, id: sha256.Sum256([]byte("attachment id")),
		size: int64(len(ciphertext)), digest: sha256.Sum256([]byte(ciphertext))}
	final := filepath.Join(directory, hex.EncodeToString(reservation.id[:]))
	stage := filepath.Join(directory, "part-"+filepath.Base(final))
	expectMissing := func(path string) {
		t.Helper()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s absent, got %v", filepath.Base(path), err)
		}
	}
	if err := lease.writeRelayAttachment(ctx, reservation, strings.NewReader(ciphertext+"extra")); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("invalid body became publishable: %v", err)
	}
	expectMissing(final)
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("unpublished stage was not retained: %v", err)
	}
	if err := lease.writeRelayAttachment(ctx, reservation, strings.NewReader(ciphertext)); err != nil {
		t.Fatalf("publish after interrupted stage: %v", err)
	}
	expectMissing(stage)
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	lease = openTestWindowsRelayAttachments(t, directory, scope)
	if err := lease.writeRelayAttachment(ctx, reservation, windowsNoAttachmentRead{t}); err != nil {
		t.Fatalf("retry after owner reopened the generation: %v", err)
	}
	if err := lease.readRelayAttachment(ctx, reservation, func(reader io.Reader) error {
		actual, err := io.ReadAll(reader)
		if string(actual) != ciphertext {
			t.Fatalf("read %q, want exact ciphertext", actual)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	foreign := reservation
	foreign.scope.GenerationID = strings.Repeat("2", 64)
	if err := lease.removeRelayAttachment(ctx, foreign); !errors.Is(err, errWindowsRelayAttachmentUnavailable) {
		t.Fatalf("different generation reached file operations: %v", err)
	}
	if err := lease.removeRelayAttachment(ctx, reservation); err != nil {
		t.Fatal(err)
	}
	expectMissing(stage)
	expectMissing(final)
	if err := lease.removeRelayAttachment(ctx, reservation); err != nil {
		t.Fatalf("repeat cleanup: %v", err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	if err := lease.writeRelayAttachment(ctx, reservation, windowsNoAttachmentRead{t}); !errors.Is(err, errWindowsRelayAttachmentUnavailable) {
		t.Fatalf("closed lease wrote: %v", err)
	}
}

func TestWindowsRelayAttachmentFilesRejectReusedNameAndExternalLink(t *testing.T) {
	ctx := t.Context()
	directory := t.TempDir()
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("b", 64), GenerationID: strings.Repeat("2", 64)}
	lease := openTestWindowsRelayAttachments(t, directory, scope)
	contents := []byte("outside the attachment directory")
	reservation := relayAttachmentReservation{scope: scope, id: sha256.Sum256([]byte("another attachment id")),
		size: int64(len(contents)), digest: sha256.Sum256(contents)}
	final := filepath.Join(directory, hex.EncodeToString(reservation.id[:]))
	if err := os.WriteFile(final, []byte("unexpected file already using this name"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := lease.writeRelayAttachment(ctx, reservation, windowsNoAttachmentRead{t}); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("wrong existing file accepted: %v", err)
	}
	if err := lease.removeRelayAttachment(ctx, reservation); !errors.Is(err, errRelayAttachmentCiphertext) {
		t.Fatalf("wrong existing file removed: %v", err)
	}
	if err := os.Remove(final); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "independent")
	if err := os.WriteFile(outside, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, final); err != nil {
		t.Fatal(err)
	}
	if err := lease.readRelayAttachment(ctx, reservation, func(io.Reader) error {
		t.Fatal("consumer reached a linked file")
		return nil
	}); !errors.Is(err, errWindowsRelayAttachmentUnavailable) {
		t.Fatalf("hard link accepted: %v", err)
	}
	if err := lease.removeRelayAttachment(ctx, reservation); !errors.Is(err, errWindowsRelayAttachmentUnavailable) {
		t.Fatalf("hard link removed: %v", err)
	}
	if actual, err := os.ReadFile(outside); err != nil || string(actual) != string(contents) {
		t.Fatalf("external file changed: %q, %v", actual, err)
	}
}

func TestWindowsRelayAttachmentFilesNeverReplaceConcurrentFinal(t *testing.T) {
	ctx := t.Context()
	directory := t.TempDir()
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("c", 64), GenerationID: strings.Repeat("3", 64)}
	lease := openTestWindowsRelayAttachments(t, directory, scope)
	ciphertext := "opaque staging bytes"
	reservation := relayAttachmentReservation{scope: scope, id: sha256.Sum256([]byte("colliding attachment id")),
		size: int64(len(ciphertext)), digest: sha256.Sum256([]byte(ciphertext))}
	final := filepath.Join(directory, hex.EncodeToString(reservation.id[:]))
	source := strings.NewReader(ciphertext)
	const existing = "existing final file"
	body := windowsAttachmentReaderFunc(func(p []byte) (int, error) {
		if source.Len() == len(ciphertext) {
			if err := os.WriteFile(final, []byte(existing), 0600); err != nil {
				return 0, err
			}
		}
		return source.Read(p)
	})
	if err := lease.writeRelayAttachment(ctx, reservation, body); !errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		t.Fatalf("publish after concurrent file creation: %v", err)
	}
	if actual, err := os.ReadFile(final); err != nil || string(actual) != existing {
		t.Fatalf("existing final changed: %q, %v", actual, err)
	}
}

type windowsAttachmentReaderFunc func([]byte) (int, error)

func (read windowsAttachmentReaderFunc) Read(p []byte) (int, error) { return read(p) }

type windowsNoAttachmentRead struct{ test *testing.T }

func (reader windowsNoAttachmentRead) Read([]byte) (int, error) {
	reader.test.Fatal("a known final object must not consume a retry body")
	return 0, io.EOF
}
