package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func relayPayloadTestScopes() (relaypolicy.FriendCodeScope, relaypolicy.FriendCodeScope) {
	previous := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	next := relaypolicy.FriendCodeScope{RelayID: previous.RelayID, GenerationID: strings.Repeat("c", 64)}
	return previous, next
}

func relayPayloadTestScopePath(root string, scope relaypolicy.FriendCodeScope) string {
	return filepath.Join(root, "relay-payload-v1", scope.RelayID+"-"+scope.GenerationID)
}

func writeRelayPayloadTestFile(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func expectRelayPayloadTestFile(t *testing.T, path, value string) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil || string(content) != value {
		t.Fatalf("synthetic file %q changed or was unavailable: %v", filepath.Base(path), err)
	}
}

func expectNoRelayPayloadTestPath(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected absent path %q, got %v", filepath.Base(path), err)
	}
}

func openRelayPayloadTestLease(t *testing.T, root string) *relayPayloadLease {
	t.Helper()
	lease, err := acquireRelayPayloadLease(root)
	if err != nil {
		t.Fatal(err)
	}
	return lease
}

func renewRelayPayloadTestLease(t *testing.T, lease *relayPayloadLease, root string) *relayPayloadLease {
	t.Helper()
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	return openRelayPayloadTestLease(t, root)
}

func expectSameRelayPayloadTestDir(t *testing.T, path, lexical string) {
	t.Helper()
	pinned, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	visible, err := os.Stat(lexical)
	if err != nil || !pinned.IsDir() || !os.SameFile(pinned, visible) {
		t.Fatalf("pinned payload directory differs from its expected inode: %v", err)
	}
}

func TestRelayPayloadRetirementPreservesBytesAndStartsEmptyGeneration(t *testing.T) {
	root := t.TempDir()
	community := filepath.Join(root, "community-sentinel")
	writeRelayPayloadTestFile(t, community, "synthetic Community room")
	previous, next := relayPayloadTestScopes()
	lease := openRelayPayloadTestLease(t, root)
	defer func() { _ = lease.close() }()
	old, err := lease.openGeneration(previous)
	if err != nil {
		t.Fatal(err)
	}
	oldActive := filepath.Join(relayPayloadTestScopePath(root, previous), "active")
	expectSameRelayPayloadTestDir(t, old.broker, filepath.Join(oldActive, "broker"))
	expectSameRelayPayloadTestDir(t, old.attachments, filepath.Join(oldActive, "attachments"))
	writeRelayPayloadTestFile(t, filepath.Join(old.broker, "opaque-message"), "synthetic queued message")
	writeRelayPayloadTestFile(t, filepath.Join(old.attachments, "opaque-file"), "synthetic encrypted attachment")
	if _, err := lease.openGeneration(next); err == nil {
		t.Fatal("live lease switched to another generation")
	}
	if err := lease.retireGeneration(previous, next); err == nil {
		t.Fatal("retirement succeeded while the old generation was still open")
	}
	lease = renewRelayPayloadTestLease(t, lease, root)
	if err := lease.retireGeneration(previous, next); err != nil {
		t.Fatal(err)
	}
	expectNoRelayPayloadTestPath(t, oldActive)
	retired := filepath.Join(relayPayloadTestScopePath(root, previous), "retired")
	expectRelayPayloadTestFile(t, filepath.Join(retired, "broker", "opaque-message"), "synthetic queued message")
	expectRelayPayloadTestFile(t, filepath.Join(retired, "attachments", "opaque-file"), "synthetic encrypted attachment")
	if _, err := lease.openGeneration(previous); !errors.Is(err, errRelayGenerationRetired) {
		t.Fatalf("reopening retired generation = %v", err)
	}
	current, err := lease.openGeneration(next)
	if err != nil {
		t.Fatal(err)
	}
	for name, directory := range map[string]string{"broker": current.broker, "attachments": current.attachments} {
		expectSameRelayPayloadTestDir(t, directory, filepath.Join(relayPayloadTestScopePath(root, next), "active", name))
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) != 0 {
			t.Fatalf("new generation %s is not empty: %v", name, err)
		}
	}
	expectRelayPayloadTestFile(t, community, "synthetic Community room")
}

func TestRelayPayloadRefusesCopiedTargetAndRetiredCollision(t *testing.T) {
	for _, collision := range []string{"copied target", "second retired directory"} {
		t.Run(collision, func(t *testing.T) {
			root := t.TempDir()
			previous, next := relayPayloadTestScopes()
			lease := openRelayPayloadTestLease(t, root)
			defer func() { _ = lease.close() }()
			old, err := lease.openGeneration(previous)
			if err != nil {
				t.Fatal(err)
			}
			oldFile := filepath.Join(relayPayloadTestScopePath(root, previous), "active", "broker", "same-payload")
			writeRelayPayloadTestFile(t, filepath.Join(old.broker, "same-payload"), "synthetic old payload")
			lease = renewRelayPayloadTestLease(t, lease, root)
			retired := filepath.Join(relayPayloadTestScopePath(root, previous), "retired")
			var collisionFile string
			if collision == "copied target" {
				newPaths, err := lease.openGeneration(next)
				if err != nil {
					t.Fatal(err)
				}
				collisionFile = filepath.Join(relayPayloadTestScopePath(root, next), "active", "broker", "same-payload")
				writeRelayPayloadTestFile(t, filepath.Join(newPaths.broker, "same-payload"), "synthetic old payload")
				lease = renewRelayPayloadTestLease(t, lease, root)
			} else {
				if err := os.Mkdir(retired, 0700); err != nil {
					t.Fatal(err)
				}
				collisionFile = filepath.Join(retired, "do-not-replace")
				writeRelayPayloadTestFile(t, collisionFile, "synthetic old payload")
			}
			if err := lease.retireGeneration(previous, next); err == nil {
				t.Fatal("retirement accepted a copied or colliding path")
			}
			expectRelayPayloadTestFile(t, oldFile, "synthetic old payload")
			expectRelayPayloadTestFile(t, collisionFile, "synthetic old payload")
			if collision == "copied target" {
				expectNoRelayPayloadTestPath(t, retired)
			}
		})
	}
}

func TestRelayPayloadPinnedBrokerPathCannotFollowReplacement(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	previous, _ := relayPayloadTestScopes()
	lease := openRelayPayloadTestLease(t, root)
	defer lease.close()
	paths, err := lease.openGeneration(previous)
	if err != nil {
		t.Fatal(err)
	}
	broker := filepath.Join(relayPayloadTestScopePath(root, previous), "active", "broker")
	moved := filepath.Join(root, "moved-fixture-broker")
	if err := os.Rename(broker, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, broker); err != nil {
		t.Fatal(err)
	}
	expectSameRelayPayloadTestDir(t, paths.broker, moved)
	writeRelayPayloadTestFile(t, filepath.Join(paths.broker, "pinned-canary"), "synthetic pinned bytes")
	expectRelayPayloadTestFile(t, filepath.Join(moved, "pinned-canary"), "synthetic pinned bytes")
	expectNoRelayPayloadTestPath(t, filepath.Join(outside, "pinned-canary"))
}

func TestRelayPayloadRefusesSymlinkPathsBeforeEffects(t *testing.T) {
	root, external := t.TempDir(), t.TempDir()
	canary := filepath.Join(external, "external-sentinel")
	writeRelayPayloadTestFile(t, canary, "synthetic outside bytes")
	rootLink := filepath.Join(root, "linked-community-root")
	if err := os.Symlink(external, rootLink); err != nil {
		t.Fatal(err)
	}
	if lease, err := acquireRelayPayloadLease(rootLink); err == nil {
		_ = lease.close()
		t.Fatal("symlink Community data root was accepted")
	}
	payloadRoot := filepath.Join(root, "relay-payload-v1")
	if err := os.Symlink(external, payloadRoot); err != nil {
		t.Fatal(err)
	}
	if lease, err := acquireRelayPayloadLease(root); err == nil {
		_ = lease.close()
		t.Fatal("symlink payload root was accepted")
	}
	if err := os.Remove(payloadRoot); err != nil {
		t.Fatal(err)
	}
	lease := openRelayPayloadTestLease(t, root)
	defer lease.close()
	previous, next := relayPayloadTestScopes()
	oldScope := relayPayloadTestScopePath(root, previous)
	if err := os.MkdirAll(oldScope, 0700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(oldScope, "active")
	if err := os.Symlink(external, active); err != nil {
		t.Fatal(err)
	}
	if _, err := lease.openGeneration(previous); err == nil {
		t.Fatal("symlink active directory was accepted")
	}
	if err := lease.retireGeneration(previous, next); err == nil {
		t.Fatal("retirement accepted a symlink active directory")
	}
	if target, err := os.Readlink(active); err != nil || target != external {
		t.Fatalf("expected rejected active symlink to be unchanged: %v", err)
	}
	expectNoRelayPayloadTestPath(t, filepath.Join(oldScope, "retired"))
	expectNoRelayPayloadTestPath(t, filepath.Join(external, "relay-payload-v1"))
	expectRelayPayloadTestFile(t, canary, "synthetic outside bytes")
}

func runRelayPayloadTestChild(t *testing.T, root, action string) {
	t.Helper()
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRelayPayloadLeaseChild$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), "PAWTALK_TEST_RELAY_PAYLOAD_ROOT="+root, "PAWTALK_TEST_RELAY_PAYLOAD_ACTION="+action)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("payload lease child %s: %v\n%s", action, err, output)
	}
}

func TestRelayPayloadLeaseExcludesSecondProcessAndRetirementSurvivesReopen(t *testing.T) {
	root := t.TempDir()
	previous, next := relayPayloadTestScopes()
	lease := openRelayPayloadTestLease(t, root)
	t.Cleanup(func() {
		if lease != nil {
			_ = lease.close()
		}
	})
	runRelayPayloadTestChild(t, root, "busy")
	// No old active directory exists. Retiring must still create a durable
	// barrier so a later Server cannot re-create an old active generation.
	if err := lease.retireGeneration(previous, next); err != nil {
		t.Fatal(err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	lease = nil
	runRelayPayloadTestChild(t, root, "retry")
	expectNoRelayPayloadTestPath(t, filepath.Join(relayPayloadTestScopePath(root, previous), "active"))
	if barrier, err := os.Stat(filepath.Join(relayPayloadTestScopePath(root, previous), "retired")); err != nil || !barrier.IsDir() {
		t.Fatalf("empty retirement barrier did not survive the retry: %v", err)
	}
}

func TestRelayPayloadLeaseSerializesOpenAndRetire(t *testing.T) {
	for range 8 {
		t.Run("contended", func(t *testing.T) {
			root := t.TempDir()
			previous, next := relayPayloadTestScopes()
			lease := openRelayPayloadTestLease(t, root)
			defer lease.close()
			ready, start := make(chan struct{}, 2), make(chan struct{})
			opened, retired := make(chan error, 1), make(chan error, 1)
			go func() {
				ready <- struct{}{}
				<-start
				_, err := lease.openGeneration(previous)
				opened <- err
			}()
			go func() {
				ready <- struct{}{}
				<-start
				retired <- lease.retireGeneration(previous, next)
			}()
			<-ready
			<-ready
			close(start)
			openErr, retireErr := <-opened, <-retired
			scopePath := relayPayloadTestScopePath(root, previous)
			var present, absent string
			switch {
			case openErr == nil && errors.Is(retireErr, errRelayPayloadBusy):
				present, absent = "active", "retired"
			case retireErr == nil && errors.Is(openErr, errRelayGenerationRetired):
				present, absent = "retired", "active"
			default:
				t.Fatalf("exactly one operation must win: open=%v retire=%v", openErr, retireErr)
			}
			if status, err := os.Stat(filepath.Join(scopePath, present)); err != nil || !status.IsDir() {
				t.Fatalf("winning operation did not install %s: %v", present, err)
			}
			expectNoRelayPayloadTestPath(t, filepath.Join(scopePath, absent))
			expectNoRelayPayloadTestPath(t, relayPayloadTestScopePath(root, next))
		})
	}
}

func TestRelayPayloadLeaseChild(t *testing.T) {
	action := os.Getenv("PAWTALK_TEST_RELAY_PAYLOAD_ACTION")
	if action == "" {
		t.Skip("helper process for the lease fixture")
	}
	root := os.Getenv("PAWTALK_TEST_RELAY_PAYLOAD_ROOT")
	lease, err := acquireRelayPayloadLease(root)
	if action == "busy" {
		if !errors.Is(err, errRelayPayloadBusy) || lease != nil {
			if lease != nil {
				_ = lease.close()
			}
			t.Fatalf("second process lease = %v, want a busy lock", err)
		}
		return
	}
	if err != nil || action != "retry" {
		t.Fatalf("lease child action %q: %v", action, err)
	}
	defer lease.close()
	previous, next := relayPayloadTestScopes()
	if err := lease.retireGeneration(previous, next); err != nil {
		t.Fatalf("second process could not repeat a completed retirement: %v", err)
	}
	if _, err := lease.openGeneration(previous); !errors.Is(err, errRelayGenerationRetired) {
		t.Fatalf("second process reopening retired generation = %v", err)
	}
}

func TestRelayRestoredPayloadRetiresWholeRootAndVerifiesAcrossReopen(t *testing.T) {
	room := t.TempDir()
	first, second := relayPayloadTestScopes()
	next := relaypolicy.FriendCodeScope{RelayID: first.RelayID, GenerationID: strings.Repeat("d", 64)}
	operation := strings.Repeat("e", 64)
	marker := filepath.Join(room, relayRetiredPayloadPrefix+operation+"-"+next.RelayID+"-"+next.GenerationID)
	community := filepath.Join(room, "membership-sentinel")
	writeRelayPayloadTestFile(t, community, "synthetic Community")

	lease := openRelayPayloadTestLease(t, room)
	defer func() { _ = lease.close() }()
	if err := lease.verifyRetiredRestoredPayload(next, operation); err == nil {
		t.Fatal("missing retirement marker was accepted")
	}
	expectNoRelayPayloadTestPath(t, filepath.Join(room, relayPayloadDirectory))
	firstPaths, err := lease.openGeneration(first)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayPayloadTestFile(t, filepath.Join(firstPaths.broker, "queued"), "first legacy queue")
	if err := lease.retireRestoredPayload(next, operation); !errors.Is(err, errRelayPayloadBusy) {
		t.Fatalf("retirement of live payload = %v", err)
	}
	lease = renewRelayPayloadTestLease(t, lease, room)
	secondPaths, err := lease.openGeneration(second)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayPayloadTestFile(t, filepath.Join(secondPaths.attachments, "opaque"), "second legacy attachment")
	lease = renewRelayPayloadTestLease(t, lease, room)

	if err := lease.retireRestoredPayload(next, operation); err != nil {
		t.Fatal(err)
	}
	expectNoRelayPayloadTestPath(t, filepath.Join(room, relayPayloadDirectory))
	expectRelayPayloadTestFile(t, filepath.Join(marker, first.RelayID+"-"+first.GenerationID, "active", "broker", "queued"), "first legacy queue")
	expectRelayPayloadTestFile(t, filepath.Join(marker, second.RelayID+"-"+second.GenerationID, "active", "attachments", "opaque"), "second legacy attachment")
	expectRelayPayloadTestFile(t, community, "synthetic Community")

	lease = renewRelayPayloadTestLease(t, lease, room)
	expectNoRelayPayloadTestPath(t, filepath.Join(room, relayPayloadDirectory))
	if err := lease.verifyRetiredRestoredPayload(next, operation); err != nil {
		t.Fatal(err)
	}
	if err := lease.retireRestoredPayload(next, operation); err != nil {
		t.Fatalf("resync exact retired root: %v", err)
	}
	if err := lease.retireRestoredPayload(first, operation); err == nil {
		t.Fatal("same operation accepted a different target")
	}
	if err := lease.verifyRetiredRestoredPayload(next, strings.Repeat("f", 64)); err == nil {
		t.Fatal("verification accepted a different operation's marker")
	}

	current, err := lease.openGeneration(next)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayPayloadTestFile(t, filepath.Join(current.broker, "new"), "reopened target")
	lease = renewRelayPayloadTestLease(t, lease, room)
	if err := lease.verifyRetiredRestoredPayload(next, operation); err == nil {
		t.Fatal("verification accepted a reopened target")
	}
	if err := lease.retireRestoredPayload(next, operation); err == nil {
		t.Fatal("retry retired the new target")
	}
	expectRelayPayloadTestFile(t, filepath.Join(relayPayloadTestScopePath(room, next), "active", "broker", "new"), "reopened target")
}

func TestRelayRestoredPayloadEmptyAndOccupiedTarget(t *testing.T) {
	_, next := relayPayloadTestScopes()
	operation := strings.Repeat("e", 64)
	t.Run("empty imported root", func(t *testing.T) {
		room := t.TempDir()
		lease := openRelayPayloadTestLease(t, room)
		defer func() { _ = lease.close() }()
		if err := lease.retireRestoredPayload(next, operation); err != nil {
			t.Fatal(err)
		}
		lease = renewRelayPayloadTestLease(t, lease, room)
		if err := lease.verifyRetiredRestoredPayload(next, operation); err != nil {
			t.Fatal(err)
		}
		expectNoRelayPayloadTestPath(t, filepath.Join(room, relayPayloadDirectory))
	})
	t.Run("only historical retirement on import", func(t *testing.T) {
		room := t.TempDir()
		previous, _ := relayPayloadTestScopes()
		oldMarker := filepath.Join(room, relayRetiredPayloadPrefix+strings.Repeat("f", 64)+"-"+previous.RelayID+"-"+previous.GenerationID)
		if err := os.Mkdir(oldMarker, 0700); err != nil {
			t.Fatal(err)
		}
		oldPayload := filepath.Join(oldMarker, "opaque")
		writeRelayPayloadTestFile(t, oldPayload, "retained earlier retirement")
		lease := openRelayPayloadTestLease(t, room)
		defer lease.close()
		if err := lease.verifyRetiredRestoredPayload(next, operation); err == nil {
			t.Fatal("historical retirement substituted for the exact marker")
		}
		if err := lease.retireRestoredPayload(next, operation); err != nil {
			t.Fatal(err)
		}
		if err := lease.verifyRetiredRestoredPayload(next, operation); err != nil {
			t.Fatal(err)
		}
		expectNoRelayPayloadTestPath(t, filepath.Join(room, relayPayloadDirectory))
		expectRelayPayloadTestFile(t, oldPayload, "retained earlier retirement")
	})
	t.Run("occupied imported target", func(t *testing.T) {
		room := t.TempDir()
		target := relayPayloadTestScopePath(room, next)
		if err := os.MkdirAll(target, 0700); err != nil {
			t.Fatal(err)
		}
		writeRelayPayloadTestFile(t, filepath.Join(target, "legacy-data"), "old target must not change")
		lease := openRelayPayloadTestLease(t, room)
		defer lease.close()
		if err := lease.retireRestoredPayload(next, operation); err == nil {
			t.Fatal("retirement accepted an occupied target")
		}
		expectRelayPayloadTestFile(t, filepath.Join(target, "legacy-data"), "old target must not change")
	})
	t.Run("target generation under another Relay ID", func(t *testing.T) {
		for _, retired := range []bool{false, true} {
			room := t.TempDir()
			payload := filepath.Join(room, relayPayloadDirectory)
			if retired {
				payload = filepath.Join(room, relayRetiredPayloadPrefix+operation+"-"+next.RelayID+"-"+next.GenerationID)
			}
			collision := filepath.Join(payload, strings.Repeat("f", 64)+"-"+next.GenerationID)
			if err := os.MkdirAll(collision, 0700); err != nil {
				t.Fatal(err)
			}
			lease := openRelayPayloadTestLease(t, room)
			err := lease.retireRestoredPayload(next, operation)
			if !errors.Is(err, errRelayPayloadUnavailable) {
				t.Fatalf("retirement accepted the target generation under another Relay ID (retired=%t): %v", retired, err)
			}
			if retired {
				err := lease.verifyRetiredRestoredPayload(next, operation)
				if !errors.Is(err, errRelayPayloadUnavailable) {
					t.Fatalf("verification accepted the archived target generation under another Relay ID: %v", err)
				}
				expectNoRelayPayloadTestPath(t, filepath.Join(room, relayPayloadDirectory))
			}
			lease.close()
		}
	})
	t.Run("symlink marker", func(t *testing.T) {
		room, outside := t.TempDir(), t.TempDir()
		marker := filepath.Join(room, relayRetiredPayloadPrefix+operation+"-"+next.RelayID+"-"+next.GenerationID)
		if err := os.Symlink(outside, marker); err != nil {
			t.Fatal(err)
		}
		lease := openRelayPayloadTestLease(t, room)
		defer lease.close()
		if err := lease.retireRestoredPayload(next, operation); err == nil {
			t.Fatal("retirement accepted a symlink marker")
		}
		if err := lease.verifyRetiredRestoredPayload(next, operation); err == nil {
			t.Fatal("verification accepted a symlink marker")
		}
		expectNoRelayPayloadTestPath(t, filepath.Join(room, relayPayloadDirectory))
	})
}
