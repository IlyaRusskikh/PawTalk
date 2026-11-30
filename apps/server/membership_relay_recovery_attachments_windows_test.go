package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

func openRecoveredWindowsPayloadForTest(t *testing.T, directory string) windows.Handle {
	t.Helper()
	name, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := windows.CloseHandle(handle); err != nil {
			t.Error(err)
		}
	})
	return handle
}

func TestRecoveredWindowsRelayRoomVerifiesPinnedNTFSInventory(t *testing.T) {
	fixture, mailbox, request, staging, _ := testRelayAttachmentCheckpoint(t)
	ctx := t.Context()
	body := []byte("synthetic published Relay ciphertext")
	reserved := reserveTestCheckpointAttachment(t, fixture, mailbox, body)
	if _, err := mailbox.upload(ctx, fixture.binding, fixture.senderToken, reserved.ID, int64(len(body)),
		attachmentTestBody(bytes.NewReader(body))); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := mailbox.gate.produceSQLiteCheckpoint(ctx, staging, request)
	if err != nil {
		t.Fatal(err)
	}
	archived := filepath.Join(staging.Name(), request.OperationID, relaySQLiteCheckpointFile)
	dataDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(dataDir, membershipDatabaseFile)
	if _, err := mailbox.gate.authority.db.ExecContext(ctx, "VACUUM INTO ?", restored); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	entry := relayAttachmentCheckpointEntry{ID: hex.EncodeToString(reserved.ID[:]), Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:])}
	entries, err := json.Marshal([]relayAttachmentCheckpointEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	makePayload := func(t *testing.T, name string) string {
		t.Helper()
		candidate := filepath.Join(t.TempDir(), name)
		if err := os.Mkdir(candidate, 0700); err != nil {
			t.Fatal(err)
		}
		return candidate
	}
	leaf := "relay-payload-" + fixture.scope.RelayID + "-" + fixture.scope.GenerationID
	verify := func(t *testing.T, handle windows.Handle, scope relaypolicy.FriendCodeScope, manifest []byte) error {
		t.Helper()
		return verifyRecoveredWindowsRelayRoom(t.Context(), dataDir, archived, handle, scope, request.Head, checkpoint.SHA256,
			bytes.NewReader(manifest))
	}
	writeCiphertext := func(t *testing.T, directory, name string, contents []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("exact inventory and reusable pinned handle", func(t *testing.T) {
		directory := makePayload(t, leaf)
		writeCiphertext(t, directory, entry.ID, body)
		handle := openRecoveredWindowsPayloadForTest(t, directory)
		for pass := 1; pass <= 2; pass++ {
			if err := verify(t, handle, fixture.scope, entries); err != nil {
				t.Fatalf("exact pinned attachment pass %d failed: %v", pass, err)
			}
		}
	})
	t.Run("one-shot worker verifies only the inherited candidate", func(t *testing.T) {
		directory := makePayload(t, leaf)
		writeCiphertext(t, directory, entry.ID, body)
		handle := openRecoveredWindowsPayloadForTest(t, directory)
		current := windows.CurrentProcess()
		var inherited windows.Handle
		if err := windows.DuplicateHandle(current, handle, current, &inherited, 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = windows.CloseHandle(inherited) })
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			name, handle, revision string
			manifest               []byte
			wantSuccess            bool
		}{
			{"exact", strconv.FormatUint(uint64(inherited), 10), strconv.FormatInt(request.Head.Revision, 10), entries, true},
			{"invalid handle", "0", strconv.FormatInt(request.Head.Revision, 10), entries, false},
			{"noncanonical revision", strconv.FormatUint(uint64(inherited), 10), "0" + strconv.FormatInt(request.Head.Revision, 10), entries, false},
			{"unmatched manifest", strconv.FormatUint(uint64(inherited), 10), strconv.FormatInt(request.Head.Revision, 10), []byte("[]"), false},
		} {
			t.Run(test.name, func(t *testing.T) {
				limit, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				command := exec.CommandContext(limit, exe, "-test.run=^TestRecoveredWindowsRelayVerifierWorkerProcess$", "--",
					"relay-recovery-verify-windows", test.handle, dataDir, archived, fixture.scope.RelayID, fixture.scope.GenerationID,
					test.revision, request.Head.Operation, request.Head.Digest, checkpoint.SHA256)
				command.Stdin = bytes.NewReader(test.manifest)
				command.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(inherited)}}
				var stderr bytes.Buffer
				command.Stderr = &stderr
				stdout, err := command.Output()
				if test.wantSuccess {
					if err != nil || string(stdout) != "pawtalk-relay-recovery-verified-v1\n" {
						t.Fatalf("worker output %q, stderr %q, error %v", stdout, stderr.String(), err)
					}
					return
				}
				var failure *exec.ExitError
				if !errors.As(err, &failure) || failure.ExitCode() != 1 || len(stdout) != 0 {
					t.Fatalf("worker output %q, stderr %q, error %v", stdout, stderr.String(), err)
				}
			})
		}
	})
	t.Run("database pins exclude writers and linked checkpoints", func(t *testing.T) {
		pins, err := pinWindowsRelayRecoveryDatabases(restored, archived)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { pins.close() }()
		for _, path := range []string{restored, archived} {
			writer, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err == nil {
				writer.Close()
				t.Fatalf("write handle opened for pinned database %s", path)
			}
			if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				t.Fatal(err)
			}
		}
		// A live writer denies verification even if it has made no changes.
		pins.close()
		pins = nil
		writer, err := os.OpenFile(restored, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		if unexpected, err := pinWindowsRelayRecoveryDatabases(restored, archived); err == nil {
			unexpected.close()
			t.Fatal("pinned database with an open writer")
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(filepath.Dir(archived), "linked.sqlite")
		if err := os.Link(archived, link); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(link) })
		if unexpected, err := pinWindowsRelayRecoveryDatabases(restored, link); err == nil {
			unexpected.close()
			t.Fatal("pinned a multiply linked checkpoint")
		}
	})
	t.Run("empty manifest cannot omit a published ledger row", func(t *testing.T) {
		handle := openRecoveredWindowsPayloadForTest(t, makePayload(t, leaf))
		if err := verify(t, handle, fixture.scope, []byte("[]")); !errors.Is(err, errRelayAttachmentCheckpointInvalid) {
			t.Fatalf("empty file set bypassed the published ledger: %v", err)
		}
	})
	t.Run("same-size altered ciphertext", func(t *testing.T) {
		directory := makePayload(t, leaf)
		writeCiphertext(t, directory, entry.ID, bytes.Repeat([]byte{'x'}, len(body)))
		if err := verify(t, openRecoveredWindowsPayloadForTest(t, directory), fixture.scope, entries); err == nil {
			t.Fatal("same-size ciphertext with the wrong digest verified")
		}
	})
	for _, name := range []string{strings.Repeat("e", 64), "part-" + entry.ID} {
		t.Run("surplus "+name[:4], func(t *testing.T) {
			directory := makePayload(t, leaf)
			writeCiphertext(t, directory, entry.ID, body)
			writeCiphertext(t, directory, name, body)
			if err := verify(t, openRecoveredWindowsPayloadForTest(t, directory), fixture.scope, entries); err == nil {
				t.Fatal("extra entry in the pinned payload verified")
			}
		})
	}
	t.Run("hardlink with exact bytes", func(t *testing.T) {
		directory := makePayload(t, leaf)
		path := filepath.Join(filepath.Dir(directory), "other-link")
		writeCiphertext(t, filepath.Dir(path), filepath.Base(path), body)
		if err := os.Link(path, filepath.Join(directory, entry.ID)); err != nil {
			t.Fatal(err)
		}
		if err := verify(t, openRecoveredWindowsPayloadForTest(t, directory), fixture.scope, entries); err == nil {
			t.Fatal("hard-linked attachment with a matching digest verified")
		}
	})
	t.Run("wrong scope or pinned folder", func(t *testing.T) {
		directory := makePayload(t, leaf)
		writeCiphertext(t, directory, entry.ID, body)
		handle := openRecoveredWindowsPayloadForTest(t, directory)
		otherScope := fixture.scope
		otherScope.GenerationID = strings.Repeat("f", 64)
		if otherScope == fixture.scope {
			otherScope.GenerationID = strings.Repeat("e", 64)
		}
		if err := verify(t, handle, otherScope, entries); err == nil {
			t.Fatal("exact payload was accepted for the wrong generation")
		}
		wrongFolder := makePayload(t, "wrong-payload")
		writeCiphertext(t, wrongFolder, entry.ID, body)
		if err := verify(t, openRecoveredWindowsPayloadForTest(t, wrongFolder), fixture.scope, entries); err == nil {
			t.Fatal("a handle at the wrong generation path verified")
		}
	})
}

func TestRecoveredWindowsRelayVerifierWorkerProcess(t *testing.T) {
	for index, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[index+1:]...)
			main()
			os.Exit(0)
		}
	}
	t.Skip("worker subprocess fixture")
}

// This subprocess creates the stopped source material for the native Manager
// restore fixture. It does not run the verification command under test.
func TestWindowsRelayRecoveryCandidateFixture(t *testing.T) {
	if len(os.Args) != 4 || os.Args[2] != "--" {
		return
	}
	root := os.Args[3]
	if !filepath.IsAbs(root) || filepath.Base(root) != "recovery-source" {
		t.Fatal("invalid isolated recovery source directory")
	}
	fixture, mailbox, request, staging, _ := testRelayAttachmentCheckpoint(t)
	body := []byte("synthetic retired checkpoint ciphertext")
	reserved := reserveTestCheckpointAttachment(t, fixture, mailbox, body)
	if _, err := mailbox.upload(t.Context(), fixture.binding, fixture.senderToken, reserved.ID, int64(len(body)),
		attachmentTestBody(bytes.NewReader(body))); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := mailbox.gate.produceSQLiteCheckpoint(t.Context(), staging, request)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := staging.ReadFile(filepath.Join(request.OperationID, relaySQLiteCheckpointFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "retired.sqlite"), snapshot, 0600); err != nil {
		t.Fatal(err)
	}
	room := filepath.Join(root, "room")
	payload := filepath.Join(room, "relay-payload-"+fixture.scope.RelayID+"-"+fixture.scope.GenerationID)
	if err := os.MkdirAll(payload, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := mailbox.gate.authority.db.ExecContext(t.Context(), "VACUUM INTO ?", filepath.Join(room, membershipDatabaseFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(room, "state.json"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(reserved.ID[:])
	if err := os.WriteFile(filepath.Join(payload, id), body, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	proof, err := json.Marshal(struct {
		RelayID, GenerationID, SQLiteSHA256 string
		Head                                relayHostAuthorityHead
		Attachments                         []relayAttachmentCheckpointEntry
	}{fixture.scope.RelayID, fixture.scope.GenerationID, checkpoint.SHA256, request.Head,
		[]relayAttachmentCheckpointEntry{{ID: id, Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:])}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "expected.json"), proof, 0600); err != nil {
		t.Fatal(err)
	}
}
