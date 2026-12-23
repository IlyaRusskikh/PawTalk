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

const communityProcessFixtureRole = "PAWTALK_TEST_COMMUNITY_PROCESS_ROLE"
const communityProcessFixtureRoot = "PAWTALK_TEST_COMMUNITY_PROCESS_ROOT"

func TestWindowsRelayCommunityProcessFixture(t *testing.T) {
	if os.Getenv(communityProcessFixtureRole) != "server" {
		return
	}
	root := os.Getenv(communityProcessFixtureRoot)
	if root == "" {
		os.Exit(2)
	}
	if err := os.WriteFile(filepath.Join(root, "ready"), []byte("ready"), 0600); err != nil {
		os.Exit(3)
	}
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(filepath.Join(root, "stop")); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	os.Exit(4)
}

func TestWindowsRelayCommunityProcessPinsGrandchildInExactJob(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "cmd.exe", "/c", executable(), "-test.run=^TestWindowsRelayCommunityProcessFixture$")
	command.Env = append(os.Environ(), communityProcessFixtureRole+"=server", communityProcessFixtureRoot+"="+root)
	finished := make(chan error, 1)
	go func() { finished <- runWindowsServerJobCommandObserved(ctx, command, job, nil) }()
	for {
		if _, err := os.Stat(filepath.Join(root, "ready")); err == nil {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("fixture exited before Server was ready: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	wrapper, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false,
		windows.GetCurrentProcessId())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(wrapper)
	previous := &windowsRelayObservedPreviousJob{root: root, wrapperPID: windows.GetCurrentProcessId(), wrapper: wrapper, job: job}
	if _, err := pinWindowsRelayCommunityProcessForImage(previous, filepath.Join(root, "wrong.exe")); !errors.Is(err, errWindowsRelayCommunityProcess) {
		t.Fatalf("foreign image was accepted: %v", err)
	}
	pinned, err := pinWindowsRelayCommunityProcessForImage(previous, executable())
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.close()
	if !pinned.live() || pinned.serverPID == pinned.parentPID || pinned.parentPID == pinned.wrapperPID {
		t.Fatal("Grandchild process chain was not pinned")
	}
	withoutImage := *pinned
	withoutImage.imagePath = ""
	if got := withoutImage.uniqueImageReason(); got != 10 {
		t.Fatalf("missing image path must remain inconclusive, reason=%d", got)
	}
	second := exec.CommandContext(ctx, "cmd.exe", "/c", executable(), "-test.run=^TestWindowsRelayCommunityProcessFixture$")
	secondRoot := t.TempDir()
	second.Env = append(os.Environ(), communityProcessFixtureRole+"=server", communityProcessFixtureRoot+"="+secondRoot)
	secondFinished := make(chan error, 1)
	go func() { secondFinished <- runWindowsServerJobCommandObserved(ctx, second, job, nil) }()
	for {
		if _, err := os.Stat(filepath.Join(secondRoot, "ready")); err == nil {
			break
		}
		select {
		case err := <-secondFinished:
			t.Fatalf("second fixture exited before duplicate proof: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if duplicate, err := pinWindowsRelayCommunityProcessForImage(previous, executable()); !errors.Is(err, errWindowsRelayCommunityProcess) {
		if duplicate != nil {
			duplicate.close()
		}
		t.Fatalf("duplicate Server runtime was accepted: %v", err)
	}
	if pinned.live() || pinned.liveReason() != 6 {
		t.Fatalf("duplicate Server must invalidate the image proof, reason=%d", pinned.liveReason())
	}
	if err := os.WriteFile(filepath.Join(root, "stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secondRoot, "stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if err := <-secondFinished; err != nil {
		t.Fatal(err)
	}
	if pinned.live() || pinned.liveReason() != 2 {
		t.Fatalf("exited Server must invalidate the pinned process, reason=%d", pinned.liveReason())
	}
}
