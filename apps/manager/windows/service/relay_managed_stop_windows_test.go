package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayManagedInputFixture(t *testing.T) {
	if len(os.Args) != 4 || os.Args[2] != "--" {
		return
	}
	if os.Args[3] == "ignores EOF" {
		time.Sleep(30 * time.Second)
	}
	if os.Args[3] == "job still active" {
		command := exec.Command(executable(), "-test.run=^TestWindowsRelayManagedInputFixture$", "--", "ignores EOF")
		if err := command.Start(); err != nil {
			os.Exit(8)
		}
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		os.Exit(6)
	}
	if os.Args[3] == "failed exit" {
		os.Exit(7)
	}
	os.Exit(0)
}

func TestWindowsRelayGracefulStopProvesCleanExit(t *testing.T) {
	for _, mode := range []string{"clean exit", "failed exit", "ignores EOF", "job still active", "lost lease", "lost authority", "authority withdrawn during stop"} {
		t.Run(mode, func(t *testing.T) {
			user, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				t.Fatal(err)
			}
			sid := user.User.Sid.String()
			descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
			if err != nil {
				t.Fatal(err)
			}
			child, err := createWindowsRelaySuspendedChildWithInput(executable(), func(_ windows.Handle) []string {
				return []string{"-test.run=^TestWindowsRelayManagedInputFixture$", "--", mode}
			}, t.TempDir(), nil, 0, descriptor, 0, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			defer child.close()
			defer drainWindowsRelayVerifiedChild(child, 2*time.Second)
			if err := child.resume(windowsRelayPipePrefix+"0123456789abcdef0123456789abcdef", [32]byte{1}); err != nil {
				t.Fatal(err)
			}
			limit := 3 * time.Second
			if mode == "ignores EOF" {
				limit = 100 * time.Millisecond
			}
			if mode == "job still active" {
				limit = 350 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			authorityChecks := 0
			err = stopWindowsRelayChildGracefully(ctx, child, func() bool { return mode != "lost lease" }, func() bool {
				authorityChecks++
				return mode != "lost authority" && (mode != "authority withdrawn during stop" || authorityChecks == 1)
			})
			if mode == "clean exit" {
				if err != nil {
					t.Fatal(err)
				}
				if err := stopWindowsRelayChildGracefully(ctx, child, func() bool { return true }, func() bool { return true }); !errors.Is(err, errWindowsRelayGracefulStopUnproven) {
					t.Fatalf("already exited child supplied a second terminal proof: %v", err)
				}
			} else if !errors.Is(err, errWindowsRelayGracefulStopUnproven) {
				t.Fatalf("ineligible process shutdown was accepted: %v", err)
			}
			if mode == "ignores EOF" && !windowsRelayProcessAlive(child.process.Process) {
				t.Fatal("graceful stop forcibly killed the unresponsive child")
			}
			if mode == "job still active" {
				if ready, err := windows.WaitForSingleObject(child.process.Process, 1000); err != nil || ready != windows.WAIT_OBJECT_0 {
					t.Fatalf("fixture Server did not exit: %d, %v", ready, err)
				}
				if active, err := windowsServerJobActiveProcesses(child.job); err != nil || active == 0 {
					t.Fatalf("fixture Job had no surviving child: %d, %v", active, err)
				}
			}
		})
	}
}

func TestWindowsRelayManagedStopWaitsForExactChildAndJob(t *testing.T) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	defer windows.TerminateJobObject(job, 1)
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	marker := filepath.Join(t.TempDir(), "grandchild")
	command := exec.Command(executable(), "-test.run=^TestWindowsServerJobChild$")
	command.Env = append(os.Environ(), serverJobFixtureRole+"=parent", serverJobFixtureMarker+"="+marker)
	commandDone := make(chan error, 1)
	go func() { commandDone <- runWindowsServerJobCommand(ctx, command, job) }()
	controllerPID, descendantPID := waitWindowsRelayManagedJobFixture(t, ctx, marker)
	controller, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, controllerPID)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(controller)
	descendant, err := windows.OpenProcess(windows.SYNCHRONIZE, false, descendantPID)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(descendant)
	if err := windows.TerminateProcess(controller, 1); err != nil {
		t.Fatal(err)
	}
	if state, err := windows.WaitForSingleObject(controller, 3000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("controller did not exit: state=%d, error=%v", state, err)
	}
	if finished, err := observeWindowsRelayChildDrained(controller, job); finished || err != nil {
		t.Fatalf("exited controller reported a drain while its descendant was alive: %t, %v", finished, err)
	}

	child := &windowsRelaySuspendedChild{process: windows.ProcessInformation{Process: controller}, job: job, resumed: true}
	beginDrain := make(chan struct{})
	launch := superviseWindowsRelayManagedLaunch(ctx, func(run context.Context) error {
		<-run.Done()
		<-beginDrain
		if err := drainWindowsRelayVerifiedChild(child, 2*time.Second); err != nil {
			return errors.Join(context.Cause(run), err)
		}
		return context.Cause(run)
	})
	defer func() {
		select {
		case <-beginDrain:
		default:
			close(beginDrain)
		}
		launch.cancel(errWindowsRelayManagedStopRequested)
		<-launch.done
	}()
	wait, finish := context.WithTimeout(ctx, 40*time.Millisecond)
	status, err := launch.stop(wait)
	finish()
	if status != windowsRelayManagedStopPending || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unfinished drain reported as stop success: %s, %v", status, err)
	}
	close(beginDrain)
	if status, err := launch.stop(ctx); status != windowsRelayManagedStopDrained || err != nil {
		t.Fatalf("same stop could not be observed through completion: %s, %v", status, err)
	}
	if state, err := windows.WaitForSingleObject(descendant, 3000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("fixture descendant did not exit after Job termination: state=%d, error=%v", state, err)
	}
	if finished, err := observeWindowsRelayChildDrained(controller, job); !finished || err != nil {
		t.Fatalf("pinned process/Job drain could not be checked again: %t, %v", finished, err)
	}
	select {
	case err := <-commandDone:
		if err == nil {
			t.Fatal("fixture controller should have exited forcibly")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func waitWindowsRelayManagedJobFixture(t *testing.T, ctx context.Context, marker string) (uint32, uint32) {
	t.Helper()
	for {
		record, err := os.ReadFile(marker)
		if err == nil {
			var parent, child uint32
			if _, err := fmt.Sscan(string(record), &parent, &child); err != nil || parent == 0 || child == 0 {
				t.Fatalf("invalid fixture process record: %v", err)
			}
			return parent, child
		}
		// NTFS can expose the marker while its atomic rename still holds it open.
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func TestWindowsRelayManagedStopQuarantinesUnprovenOrUnexpectedExit(t *testing.T) {
	if drained, err := observeWindowsRelayChildDrained(windows.CurrentProcess(), 0); drained ||
		!errors.Is(err, errWindowsRelayManagedDrainUnproven) {
		t.Fatalf("missing Job accepted as a drain: %t, %v", drained, err)
	}
	for _, tc := range []struct {
		name string
		run  func(context.Context) error
		want error
	}{
		{"missing-drain-proof", func(ctx context.Context) error {
			<-ctx.Done()
			return errors.Join(context.Cause(ctx), errWindowsRelayManagedDrainUnproven)
		}, errWindowsRelayManagedDrainUnproven},
		{"unexpected-exit-zero", func(context.Context) error { return nil }, errWindowsRelayManagedRunEnded},
		{"startup-lost", func(context.Context) error { return errWindowsRelayPeer }, errWindowsRelayPeer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launch := superviseWindowsRelayManagedLaunch(t.Context(), tc.run)
			for range 2 {
				if status, err := launch.stop(t.Context()); status != windowsRelayManagedStopQuarantined || !errors.Is(err, tc.want) {
					t.Fatalf("unverified run reported as stopped: %s, %v", status, err)
				}
			}
		})
	}
}
