package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func fixtureWindowsRelayEnrollmentPublisher(t *testing.T) *windowsRelayEnrollmentPublisher {
	t.Helper()
	owner, service := fixtureWindowsRelayEnrollmentSIDs(t)
	root := windowsRelayQualifiedTestDirectory(t)
	parent := filepath.Dir(windowsRelayEnrollmentPath(root))
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	directories, err := pinWindowsRelayLaunchDirectories(parent)
	if err != nil {
		t.Fatal(err)
	}
	publisher := &windowsRelayEnrollmentPublisher{root: root, owner: owner, service: service, directories: directories}
	t.Cleanup(publisher.directories.close)
	return publisher
}

func requireWindowsRelayMissingFixtureFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected fixture file at %s: %v", path, err)
	}
}

func TestWindowsRelayEnrollmentPublisherCreatesImmutableDenyMarker(t *testing.T) {
	publisher := fixtureWindowsRelayEnrollmentPublisher(t)
	path := windowsRelayEnrollmentPath(publisher.root)
	current := func() bool { return true }
	if err := publishWindowsRelayEnrollmentMarker(publisher.root, current); err == nil {
		t.Fatal("production publisher accepted the fixture installation")
	}
	if err := publisher.publishMarker(nil); !errors.Is(err, errWindowsRelayEnrollmentInvalid) {
		t.Fatalf("absent enrollment authorization accepted: %v", err)
	}
	if err := publisher.publishMarker(func() bool { return false }); !errors.Is(err, errWindowsRelayEnrollmentInvalid) {
		t.Fatalf("retired enrollment authorization accepted: %v", err)
	}
	requireWindowsRelayMissingFixtureFile(t, path)
	if err := publisher.publishMarker(current); err != nil {
		t.Fatal(err)
	}
	original, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	present, err := readWindowsRelayEnrollment(publisher.root, func(string) (*windows.SID, *windows.SID, error) {
		return publisher.owner, publisher.service, nil
	})
	if err != nil || !present {
		t.Fatalf("published marker not readable: present=%t, error=%v", present, err)
	}
	if err := publisher.publishMarker(current); !errors.Is(err, windows.ERROR_FILE_EXISTS) {
		t.Fatalf("marker publication allowed replacement: %v", err)
	}
	currentRecord, err := os.Lstat(path)
	if err != nil || !os.SameFile(original, currentRecord) {
		t.Fatalf("marker identity changed: %v", err)
	}
}

func TestWindowsRelayEnrollmentPublisherPreservesBarrierAfterAuthorizationLoss(t *testing.T) {
	publisher := fixtureWindowsRelayEnrollmentPublisher(t)
	checks := 0
	err := publisher.publishMarker(func() bool {
		checks++
		return checks == 1
	})
	if !errors.Is(err, errWindowsRelayEnrollmentInvalid) || checks != 2 {
		t.Fatalf("changed enrollment intent reported as published: checks=%d, error=%v", checks, err)
	}
	marker, err := openWindowsRelayEnrollmentLease(publisher.root, publisher.owner, publisher.service)
	if err != nil {
		t.Fatalf("denial barrier removed on authorization loss: %v", err)
	}
	windows.CloseHandle(marker)
}

func TestWindowsRelayEnrolledParkValidatesMarkerBeforeFenceAndPinsBoth(t *testing.T) {
	for _, variant := range []string{"missing", "invalid", "valid"} {
		t.Run(variant, func(t *testing.T) {
			publisher := fixtureWindowsRelayEnrollmentPublisher(t)
			fixtureRelaySCMFence(t, publisher.root, publisher.owner, publisher.service)
			switch variant {
			case "invalid":
				writeFixtureWindowsRelayEnrollment(t, publisher.root, "incomplete", publisher.owner, publisher.service, false)
			case "valid":
				if err := publisher.publishMarker(func() bool { return true }); err != nil {
					t.Fatal(err)
				}
			}
			marker, fence, err := openWindowsRelayEnrolledPark(publisher.root, publisher.owner, publisher.service)
			if variant != "valid" {
				if !errors.Is(err, errWindowsRelayEnrollmentInvalid) || marker != 0 || fence != 0 {
					t.Fatalf("orphan fence accepted with %s marker: %d, %d, %v", variant, marker, fence, err)
				}
				return
			}
			if err != nil || marker == 0 || fence == 0 {
				t.Fatalf("qualified marker and fence rejected: %v", err)
			}
			defer windows.CloseHandle(marker)
			defer windows.CloseHandle(fence)
			handle, err := windows.CreateFile(wide(windowsRelayEnrollmentPath(publisher.root)), windows.GENERIC_WRITE|windows.DELETE,
				windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
			if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				if err == nil {
					windows.CloseHandle(handle)
				}
				t.Fatalf("live enrollment marker can be changed or removed: %v", err)
			}
		})
	}
}

func TestWindowsRelayEnrollmentPublicationFixtureProcess(t *testing.T) {
	if len(os.Args) != 5 || os.Args[2] != "--" {
		return
	}
	directory := os.Args[4]
	switch os.Args[3] {
	case "wrapper":
		job, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(job)
		writeFixtureWindowsRelayJobNumber(t, filepath.Join(directory, "job"), uint64(job))
		member := exec.Command(executable(), "-test.run=^TestWindowsRelayEnrollmentPublicationFixtureProcess$", "--", "member", directory)
		if err := runWindowsServerJobCommand(t.Context(), member, job); err != nil {
			t.Fatal(err)
		}
	case "member":
		writeFixtureWindowsRelayJobNumber(t, filepath.Join(directory, "member"), uint64(os.Getpid()))
		time.Sleep(12 * time.Second)
	}
}

func writeFixtureWindowsRelayJobNumber(t *testing.T, path string, number uint64) {
	t.Helper()
	if err := os.WriteFile(path+".tmp", fmt.Append(nil, number), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func readFixtureWindowsRelayJobNumber(t *testing.T, ctx context.Context, path string) uint64 {
	t.Helper()
	for {
		body, err := os.ReadFile(path)
		if err == nil {
			var number uint64
			if _, err := fmt.Sscan(string(body), &number); err != nil || number == 0 {
				t.Fatalf("invalid fixture process/Job number: %v", err)
			}
			return number
		}
		// Windows may briefly deny a read while the publishing rename still
		// holds its file handle. Retry the observation under the same deadline.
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

func TestWindowsRelayEnrollmentPublisherRequiresPinnedPreviousJobDrain(t *testing.T) {
	publisher := fixtureWindowsRelayEnrollmentPublisher(t)
	path := windowsRelayParkFencePath(publisher.root)
	current := func() bool { return true }
	if err := publisher.publishFirstFence(nil, current); !errors.Is(err, errWindowsRelayEnrollmentDrain) {
		t.Fatalf("unobserved Job accepted: %v", err)
	}
	requireWindowsRelayMissingFixtureFile(t, path)

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	directory := t.TempDir()
	wrapper := exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelayEnrollmentPublicationFixtureProcess$", "--", "wrapper", directory)
	if err := wrapper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if wrapper.ProcessState == nil {
			_ = wrapper.Process.Kill()
			_ = wrapper.Wait()
		}
	}()
	pid := uint32(wrapper.Process.Pid)
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_DUP_HANDLE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	sourceJob := windows.Handle(readFixtureWindowsRelayJobNumber(t, ctx, filepath.Join(directory, "job")))
	var job windows.Handle
	if err := windows.DuplicateHandle(process, sourceJob, windows.CurrentProcess(), &job, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	defer windows.TerminateJobObject(job, 1)
	memberPID := uint32(readFixtureWindowsRelayJobNumber(t, ctx, filepath.Join(directory, "member")))
	member, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, memberPID)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(member)
	unrelated, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(unrelated)
	if previous, err := observeWindowsRelayPreviousJob(publisher.root, pid, process, member, unrelated); previous != nil ||
		!errors.Is(err, errWindowsRelayEnrollmentDrain) {
		t.Fatalf("unrelated Job accepted: %v", err)
	}
	previous, err := observeWindowsRelayPreviousJob(publisher.root, pid, process, member, job)
	if err != nil {
		t.Fatal(err)
	}
	defer previous.close()
	if err := publisher.publishFirstFence(previous, current); !errors.Is(err, errWindowsRelayEnrollmentDrain) {
		t.Fatalf("running wrapper accepted: %v", err)
	}
	if err := wrapper.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := wrapper.Wait(); err == nil {
		t.Fatal("fixture wrapper exit should be forced")
	}
	if err := publisher.publishFirstFence(previous, current); !errors.Is(err, errWindowsRelayEnrollmentDrain) {
		t.Fatalf("surviving Job member accepted after wrapper stopped: %v", err)
	}
	if err := drainWindowsServerJob(job, time.Second); err != nil {
		t.Fatal(err)
	}
	if state, err := windows.WaitForSingleObject(member, 3000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("Job member did not exit: %d, %v", state, err)
	}
	if afterExit, err := observeWindowsRelayPreviousJob(publisher.root, pid, process, member, job); afterExit != nil ||
		!errors.Is(err, errWindowsRelayEnrollmentDrain) {
		t.Fatalf("retrospective observation accepted: %v", err)
	}
	if err := publisher.publishFirstFence(previous, current); !errors.Is(err, errWindowsRelayEnrollmentInvalid) {
		t.Fatalf("fence allowed without protected deny marker: %v", err)
	}
	requireWindowsRelayMissingFixtureFile(t, path)
	if err := publisher.publishMarker(current); err != nil {
		t.Fatal(err)
	}
	otherRoot := *previous
	otherRoot.root = filepath.Join(publisher.root, "other")
	if err := publisher.publishFirstFence(&otherRoot, current); !errors.Is(err, errWindowsRelayEnrollmentDrain) {
		t.Fatalf("proof from another installation accepted: %v", err)
	}
	if err := publisher.publishFirstFence(previous, func() bool { return false }); !errors.Is(err, errWindowsRelayEnrollmentInvalid) {
		t.Fatalf("fence allowed without current intent: %v", err)
	}
	if err := publisher.publishFirstFence(previous, current); err != nil {
		t.Fatal(err)
	}
	fence, err := openWindowsRelaySCMFence(publisher.root, publisher.owner, publisher.service)
	if err != nil {
		t.Fatalf("published fence rejected by runtime validator: %v", err)
	}
	windows.CloseHandle(fence)
	if err := publisher.publishFirstFence(previous, current); !errors.Is(err, windows.ERROR_FILE_EXISTS) {
		t.Fatalf("fence publication allowed replacement: %v", err)
	}
}
