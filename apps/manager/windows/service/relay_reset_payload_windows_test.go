package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayRetirementReconcilesTwoNamespacesAfterNativeRenameFailure(t *testing.T) {
	for _, detached := range []bool{false, true} {
		name := "current"
		if detached {
			name = "detached"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newWindowsRelayRetirementFixture(t, detached)
			ctx := t.Context()
			lease := fixture.open(t)
			oldAttachments := filepath.Join(fixture.room, lease.slots[0].old)
			oldBroker := filepath.Join(fixture.control, lease.slots[1].old)
			retiredAttachments := filepath.Join(fixture.room, lease.slots[0].retired)
			retiredBroker := filepath.Join(fixture.control, lease.slots[1].retired)
			fixtureWindowsRelayPlanWrite(t, filepath.Join(oldAttachments, "ciphertext"), []byte("old attachment"))
			fixtureWindowsRelayPlanWrite(t, filepath.Join(oldBroker, "messages"), []byte("old JetStream bytes"))
			unselectedBroker := filepath.Join(fixture.control, windowsRelayBrokerLeaf(fixture.scope.PreviousRelayID,
				fixture.scope.PreviousGeneration, fixture.otherVolume))
			fixtureWindowsRelayPlanWrite(t, filepath.Join(unselectedBroker, "messages"), []byte("separate unselected room"))
			if receipt, err := lease.verify(ctx); receipt != "" || !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("verification created or adopted an unprepared retirement: %q, %v", receipt, err)
			}
			// The native broker holds a no-delete directory pin. This fixture
			// deliberately leaves an equivalent stale pin on the second slot.
			oldWriter, err := windows.CreateFile(wide(oldBroker), windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
			if err != nil {
				t.Fatal(err)
			}
			if receipt, err := lease.retire(ctx); receipt != "" || err == nil {
				t.Fatalf("partial native retirement granted a receipt: %q, %v", receipt, err)
			} else {
				t.Logf("native partial failure: %v", err)
			}
			windows.CloseHandle(oldWriter)
			assertWindowsRelayRetirementPath(t, oldAttachments, false)
			assertWindowsRelayRetirementPath(t, oldBroker, true)
			assertWindowsRelayRetirementPath(t, retiredAttachments, true)
			assertWindowsRelayRetirementPath(t, retiredBroker, false)
			assertWindowsRelayRetirementPath(t, filepath.Join(fixture.control, lease.journal), true)
			if receipt, err := lease.verify(ctx); receipt != "" || err == nil {
				t.Fatalf("partial retirement verified: %q, %v", receipt, err)
			}
			lease.close()
			changed := fixture.scope
			changed.Operation = strings.Repeat("d", 64)
			other := fixture.openScope(t, changed)
			if receipt, err := other.retire(ctx); receipt != "" || err == nil {
				t.Fatalf("a different operation adopted a partial retirement: %q, %v", receipt, err)
			}
			other.close()
			lease = fixture.open(t)
			receipt, err := lease.retire(ctx)
			if err != nil || !windowsRelayLaunchHex(receipt, 64) {
				t.Fatalf("exact native retry failed: %q, %v", receipt, err)
			}
			lease.close()
			lease = fixture.open(t)
			for _, verify := range []func(context.Context) (string, error){lease.verify, lease.retire} {
				if repeated, err := verify(ctx); err != nil || repeated != receipt {
					t.Fatalf("exact retirement reconciliation changed the receipt: %q, %v", repeated, err)
				}
			}
			// A later new-generation namespace is never mistaken for old payload
			// on a committed reset retry. The private supervisor must refuse to
			// repeat retirement until it can separately qualify this state.
			for _, slot := range lease.slots {
				parent := fixture.room
				if slot.parent == lease.control {
					parent = fixture.control
				}
				next := filepath.Join(parent, slot.next)
				fixtureWindowsRelayPlanWrite(t, filepath.Join(next, "new-ciphertext"), []byte("new generation"))
				if repeated, err := lease.retire(ctx); repeated != "" || err == nil {
					t.Fatalf("new-generation namespace was accepted as an exact retry: %q, %v", repeated, err)
				}
				if bytes, err := os.ReadFile(filepath.Join(next, "new-ciphertext")); err != nil || string(bytes) != "new generation" {
					t.Fatalf("retry changed new-generation bytes: %v", err)
				}
				if err := os.Remove(filepath.Join(next, "new-ciphertext")); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(next); err != nil {
					t.Fatal(err)
				}
			}
			if detached {
				marker := filepath.Join(fixture.control, fixture.scope.Volume+".relay-restore.json")
				exact, err := os.ReadFile(marker)
				if err != nil {
					t.Fatal(err)
				}
				fixtureWindowsRelayPlanWrite(t, marker, []byte(strings.Replace(string(exact), fixture.scope.RestoreOperation, strings.Repeat("9", 64), 1)))
				if repeated, err := lease.verify(ctx); repeated != "" || err == nil {
					t.Fatalf("changed detached creation marker admitted: %q, %v", repeated, err)
				}
				fixtureWindowsRelayPlanWrite(t, marker, exact)
			}
			assertWindowsRelayRetirementPath(t, oldAttachments, false)
			assertWindowsRelayRetirementPath(t, oldBroker, false)
			for path, expected := range map[string]string{filepath.Join(retiredAttachments, "ciphertext"): "old attachment",
				filepath.Join(retiredBroker, "messages"): "old JetStream bytes", filepath.Join(unselectedBroker, "messages"): "separate unselected room"} {
				if body, err := os.ReadFile(path); err != nil || string(body) != expected {
					t.Fatalf("retirement changed payload bytes: %v", err)
				}
			}
			journal := filepath.Join(fixture.control, lease.journal)
			lease.close()
			if err := os.Rename(journal, journal+".missing-fixture"); err != nil {
				t.Fatal(err)
			}
			other = fixture.openScope(t, changed)
			if repeated, err := other.retire(ctx); repeated != "" || err == nil {
				t.Fatalf("a replacement operation adopted retirement without its journal: %q, %v", repeated, err)
			}
			other.close()
			if err := os.Rename(journal+".missing-fixture", journal); err != nil {
				t.Fatal(err)
			}
			lease = fixture.open(t)
			// A recreated old-generation capability is not a valid match for a
			// previously verified receipt. It is never moved or silently reused.
			fixtureWindowsRelayPlanWrite(t, filepath.Join(oldBroker, "foreign"), []byte("recreated namespace"))
			if repeated, err := lease.verify(ctx); repeated != "" || err == nil {
				t.Fatalf("recreated prior generation admitted: %q, %v", repeated, err)
			}
			assertWindowsRelayRetirementPath(t, filepath.Join(oldBroker, "foreign"), true)
		})
	}
}

func TestWindowsRelayRetirementRequiresExactStoppedAuthorityAndPristineTarget(t *testing.T) {
	fixture := newWindowsRelayRetirementFixture(t, false)
	ctx := t.Context()
	lease := fixture.open(t)
	old := filepath.Join(fixture.room, lease.slots[0].old)
	next := filepath.Join(fixture.room, lease.slots[0].next)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(old, "ciphertext"), []byte("old"))
	fixtureWindowsRelayPlanWrite(t, next, []byte("foreign non-directory at pristine target"))
	if receipt, err := lease.retire(ctx); receipt != "" || err == nil {
		t.Fatalf("occupied next generation admitted: %q, %v", receipt, err)
	}
	assertWindowsRelayRetirementPath(t, old, true)
	assertWindowsRelayRetirementPath(t, filepath.Join(fixture.control, lease.journal), false)
	if err := os.Rename(next, filepath.Join(fixture.room, "foreign-target")); err != nil {
		t.Fatal(err)
	}
	fixture.stale = true
	if receipt, err := lease.retire(ctx); receipt != "" || !errors.Is(err, errWindowsRelayRetirement) {
		t.Fatalf("stale host authority admitted: %q, %v", receipt, err)
	}
	assertWindowsRelayRetirementPath(t, old, true)
	fixture.stale = false
	if receipt, err := lease.retire(ctx); err != nil || receipt == "" {
		t.Fatalf("one originally absent namespace was not reconciled: %q, %v", receipt, err)
	}
	assertWindowsRelayRetirementPath(t, filepath.Join(fixture.control, lease.slots[1].retired), false)
	fixture.stale = true
	if receipt, err := lease.verify(ctx); receipt != "" || err == nil {
		t.Fatalf("finalize would accept a changed authority: %q, %v", receipt, err)
	}
}

func TestWindowsRelayRetirementRecoversAfterProcessExitBetweenNamespaces(t *testing.T) {
	const childRoot = "PAWTALK_TEST_WINDOWS_RELAY_PAYLOAD_EXIT_ROOT"
	if root := os.Getenv(childRoot); root != "" {
		var scope windowsRelayRetirementScope
		marker, markerErr := os.ReadFile(filepath.Join(root, "retirement-fixture-only"))
		handle, err := strconv.ParseUint(os.Getenv("PAWTALK_TEST_WINDOWS_RELAY_PAYLOAD_EXIT_FENCE"), 10, 64)
		if markerErr != nil || string(marker) != "isolated process-exit fixture" || err != nil || json.NewDecoder(os.Stdin).Decode(&scope) != nil {
			t.Fatal("Invalid isolated retirement test child")
		}
		var lease *windowsRelayPayloadRetirement
		current := func() error {
			if lease != nil {
				attachment := filepath.Join(root, "var", "lib", "pawtalk-data", scope.Volume, lease.slots[0].retired)
				if _, err := os.Stat(attachment); err == nil {
					os.Exit(41) // Simulate process loss before the second rename.
				}
			}
			return nil
		}
		lease, err = openWindowsRelayPayloadRetirement(root, windows.Handle(handle), scope, current, windowsRelayRetirementFixtureAccess(t))
		if err != nil {
			t.Fatal(err)
		}
		defer lease.close()
		_, err = lease.retire(t.Context())
		t.Fatalf("test child did not reach the interruption boundary: %v", err)
	}
	fixture := newWindowsRelayRetirementFixture(t, true)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(fixture.root, "retirement-fixture-only"), []byte("isolated process-exit fixture"))
	lease := fixture.open(t)
	fixtureWindowsRelayPlanWrite(t, filepath.Join(fixture.room, lease.slots[0].old, "ciphertext"), []byte("old attachment"))
	fixtureWindowsRelayPlanWrite(t, filepath.Join(fixture.control, lease.slots[1].old, "messages"), []byte("old JetStream bytes"))
	retiredAttachments := filepath.Join(fixture.room, lease.slots[0].retired)
	oldBroker := filepath.Join(fixture.control, lease.slots[1].old)
	lease.close()
	inherited, err := duplicateWindowsRelayRecoveryFence(fixture.fence)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsRelayRetirementRecoversAfterProcessExitBetweenNamespaces$")
	process.Env = append(os.Environ(), childRoot+"="+fixture.root, "PAWTALK_TEST_WINDOWS_RELAY_PAYLOAD_EXIT_FENCE="+strconv.FormatUint(uint64(inherited), 10))
	process.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(inherited)}}
	process.Stdin = strings.NewReader(string(fixtureWindowsRelayPlanJSON(t, fixture.scope)))
	output, runErr := process.CombinedOutput()
	windows.CloseHandle(inherited)
	var exit *exec.ExitError
	if !errors.As(runErr, &exit) || exit.ExitCode() != 41 {
		t.Fatalf("did not observe the intended process exit: %v\n%s", runErr, output)
	}
	assertWindowsRelayRetirementPath(t, retiredAttachments, true)
	assertWindowsRelayRetirementPath(t, oldBroker, true)
	// Drop and reacquire the original file lease as well. The next recovery
	// uses the same durable fence object but no inherited process state.
	if err := windows.CloseHandle(fixture.fence); err != nil {
		t.Fatal(err)
	}
	fixture.fence = 0
	fence, err := windows.CreateFile(wide(windowsRelayParkFencePath(fixture.root)), windows.GENERIC_READ, 0,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	fixture.fence = fence
	lease = fixture.open(t)
	if receipt, err := lease.verify(t.Context()); receipt != "" || err == nil {
		t.Fatalf("process exit incorrectly made a partial retirement verifiable: %q, %v", receipt, err)
	}
	if receipt, err := lease.retire(t.Context()); err != nil || receipt == "" {
		t.Fatalf("unable to recover the exact interrupted retirement: %q, %v", receipt, err)
	}
	assertWindowsRelayRetirementPath(t, oldBroker, false)
}

type windowsRelayRetirementFixture struct {
	root, control, room, otherVolume string
	fence                            windows.Handle
	scope                            windowsRelayRetirementScope
	access                           windowsRelayRetirementAccess
	stale                            bool
}

func newWindowsRelayRetirementFixture(t *testing.T, detached bool) *windowsRelayRetirementFixture {
	t.Helper()
	root := windowsRelayQualifiedTestDirectory(t)
	project := "pawtalk-012345abcdef"
	volume, other := project, project+"-restore-abcdef123456"
	restore := ""
	if detached {
		volume, other = other, volume
		restore = strings.Repeat("e", 64)
	}
	control, room := filepath.Join(root, "var", "lib", "pawtalk-manager"), filepath.Join(root, "var", "lib", "pawtalk-data", volume)
	for _, path := range []string{control, room} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	fixtureWindowsRelayPlanWrite(t, room+".owner", []byte(project))
	fence, err := windows.CreateFile(wide(windowsRelayParkFencePath(root)), windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
		nil, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	directories, err := pinWindowsRelayLaunchDirectories(room)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := windowsRelayRetirementObject(directories[len(directories)-1], true)
	directories.close()
	if err != nil {
		windows.CloseHandle(fence)
		t.Fatal(err)
	}
	if detached {
		marker := map[string]any{"schema": 1, "project": project, "volume": volume, "restoreOperation": restore,
			"volumeSerial": fmt.Sprintf("%08x", identity.Volume), "fileIndex": fmt.Sprintf("%016x", identity.File)}
		fixtureWindowsRelayPlanWrite(t, filepath.Join(control, volume+".relay-restore.json"), fixtureWindowsRelayPlanJSON(t, marker))
	}
	fixture := &windowsRelayRetirementFixture{root: root, control: control, room: room, otherVolume: other, fence: fence,
		scope: windowsRelayRetirementScope{Project: project, Volume: volume, Proposal: strings.Repeat("1", 64), Operation: strings.Repeat("2", 64),
			RestoreOperation: restore, PreviousRelayID: strings.Repeat("a", 64), PreviousGeneration: strings.Repeat("b", 64),
			RelayID: strings.Repeat("a", 64), Generation: strings.Repeat("c", 64), Room: identity}}
	t.Cleanup(func() {
		if fixture.fence != 0 {
			_ = windows.CloseHandle(fixture.fence)
		}
	})
	fixture.access = windowsRelayRetirementFixtureAccess(t)
	return fixture
}

func windowsRelayRetirementFixtureAccess(t *testing.T) windowsRelayRetirementAccess {
	t.Helper()
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	user := token.User.Sid
	security, err := windows.SecurityDescriptorFromString("O:" + user.String() + "D:P(A;;FA;;;" + user.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	journalACL := func(handle windows.Handle) bool {
		descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil || windowsRelayParkDACL(descriptor, 1) == nil {
			if descriptor != nil {
				flags, _, _ := descriptor.Control()
				acl, _, _ := descriptor.DACL()
				t.Logf("journal DACL flags %x: %+v", flags, acl)
			}
			return false
		}
		owner, _, err := descriptor.Owner()
		return err == nil && owner.Equals(user)
	}
	ordinaryACL := func(windows.Handle) bool { return true }
	return windowsRelayRetirementAccess{control: ordinaryACL, room: ordinaryACL, journal: journalACL, journalSecurity: security}
}

func (fixture *windowsRelayRetirementFixture) open(t *testing.T) *windowsRelayPayloadRetirement {
	t.Helper()
	return fixture.openScope(t, fixture.scope)
}

func (fixture *windowsRelayRetirementFixture) openScope(t *testing.T, scope windowsRelayRetirementScope) *windowsRelayPayloadRetirement {
	t.Helper()
	lease, err := openWindowsRelayPayloadRetirement(fixture.root, fixture.fence, scope, func() error {
		if fixture.stale {
			return errWindowsRelayRetirement
		}
		return nil
	}, fixture.access)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.close)
	return lease
}

func assertWindowsRelayRetirementPath(t *testing.T, path string, present bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if (present && err != nil) || (!present && !os.IsNotExist(err)) {
		t.Fatalf("presence of %s is %v, want %t", filepath.Base(path), err, present)
	}
}
