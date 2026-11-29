package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const snapshotFixtureRole = "PAWTALK_TEST_JOB_SNAPSHOT_ROLE"
const snapshotFixtureRoot = "PAWTALK_TEST_JOB_SNAPSHOT_ROOT"

func TestWindowsRelayJobSnapshotProcessFixture(t *testing.T) {
	root := os.Getenv(snapshotFixtureRoot)
	switch os.Getenv(snapshotFixtureRole) {
	case "wrapper":
		runWindowsRelaySnapshotWrapperFixture(t, root)
	case "controller":
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		waitForWindowsRelaySnapshotFile(t, ctx, filepath.Join(root, "stop"))
	}
}

func waitForWindowsRelaySnapshotFile(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("fixture did not publish %s: %v", filepath.Base(path), ctx.Err())
		case <-ticker.C:
		}
	}
}

func runWindowsRelaySnapshotWrapperFixture(t *testing.T, root string) {
	t.Helper()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := createWindowsRelayJobSnapshotPipe(windowsRelayJobSnapshotName(root), user.User.Sid, user.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pipe)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	child := exec.Command(executable(), "-test.run=^TestWindowsRelayJobSnapshotProcessFixture$")
	child.Env = append(os.Environ(), snapshotFixtureRole+"=controller")
	var done chan struct{}
	var readyErr error
	runErr := runWindowsServerJobCommandObserved(ctx, child, job, func(process windows.Handle) {
		var pinned windows.Handle
		host := windows.CurrentProcess()
		if readyErr = windows.DuplicateHandle(host, process, host, &pinned, 0, false, windows.DUPLICATE_SAME_ACCESS); readyErr != nil {
			cancel()
			return
		}
		done = make(chan struct{})
		go func() {
			defer close(done)
			defer windows.CloseHandle(pinned)
			serveWindowsRelayJobSnapshots(ctx, pipe, pinned, job, user.User.Sid)
		}()
		if readyErr = os.WriteFile(filepath.Join(root, "ready"), nil, 0600); readyErr != nil {
			cancel()
		}
	})
	cancel()
	if done != nil {
		<-done
	}
	if readyErr != nil || runErr != nil {
		t.Fatal(errors.Join(readyErr, runErr))
	}
	if err := drainWindowsServerJob(job, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayJobSnapshotPinsWrapperJobWithQueryOnlyAccess(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelayJobSnapshotProcessFixture$")
	command.Env = append(os.Environ(), snapshotFixtureRole+"=wrapper", snapshotFixtureRoot+"="+root)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	var waited bool
	defer func() {
		if !waited {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	wrapper, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE|windows.PROCESS_DUP_HANDLE,
		false, uint32(command.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(wrapper)
	waitForWindowsRelaySnapshotFile(t, ctx, filepath.Join(root, "ready"))
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	observation, err := readWindowsRelayJobSnapshot(ctx, root, wrapper, user.User.Sid, user.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	defer observation.close()
	if active, err := windowsServerJobActiveProcesses(observation.job); err != nil || active == 0 {
		t.Fatalf("pinned Job should have an active controller: %d %v", active, err)
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if _, err := windows.SetInformationJobObject(observation.job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("observation must not permit changes to the Job: %v", err)
	}
	if err := observation.requireDrained(root); !errors.Is(err, errWindowsRelayEnrollmentDrain) {
		t.Fatalf("running wrapper should not count as drained: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	waitErr := command.Wait()
	waited = true
	if waitErr != nil {
		t.Fatal(waitErr)
	}
	if err := observation.requireDrained(root); err != nil {
		t.Fatal(err)
	}
}
