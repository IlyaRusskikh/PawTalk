package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const serverJobFixtureRole = "PAWTALK_TEST_SERVER_JOB_ROLE"
const serverJobFixtureMarker = "PAWTALK_TEST_SERVER_JOB_MARKER"

func TestWindowsServerJobChild(t *testing.T) {
	switch os.Getenv(serverJobFixtureRole) {
	case "parent":
		args := []string{"-test.run", "^TestWindowsServerJobChild$"}
		child := exec.Command(executable(), args...)
		child.Env = append(os.Environ(), serverJobFixtureRole+"=grandchild")
		if err := child.Run(); err != nil {
			t.Fatal(err)
		}
	case "grandchild":
		marker := os.Getenv(serverJobFixtureMarker)
		processes := fmt.Appendf(nil, "%d %d", os.Getppid(), os.Getpid())
		if err := os.WriteFile(marker+".tmp", processes, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(marker+".tmp", marker); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Second)
	}
}

func TestWindowsServerJobDrainsControllerAndDescendant(t *testing.T) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	defer windows.TerminateJobObject(job, 1)
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	marker := filepath.Join(t.TempDir(), "grandchild ready")
	command := exec.Command(executable(), "-test.run", "^TestWindowsServerJobChild$")
	command.Env = append(os.Environ(), serverJobFixtureRole+"=parent", serverJobFixtureMarker+"="+marker)
	done := make(chan error, 1)
	go func() { done <- runWindowsServerJobCommand(ctx, command, job) }()
	var controller, descendant uint32
	for {
		if recorded, err := os.ReadFile(marker); err == nil {
			if _, err := fmt.Sscan(string(recorded), &controller, &descendant); err != nil {
				t.Fatal(err)
			}
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("controller exited before its child was ready: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	isProcessInJob := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
	for _, pid := range []uint32{controller, descendant} {
		process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			t.Fatal(err)
		}
		var inJob int32
		ok, _, callErr := isProcessInJob.Call(uintptr(process), uintptr(job), uintptr(unsafe.Pointer(&inJob)))
		windows.CloseHandle(process)
		if ok == 0 || inJob == 0 {
			t.Fatalf("process %d was not assigned to the service Job: %v", pid, callErr)
		}
	}
	if err := drainWindowsServerJob(job, time.Second); err != nil {
		t.Fatal(err)
	}
	if active, err := windowsServerJobActiveProcesses(job); err != nil || active != 0 {
		t.Fatalf("service Job not drained: %d, %v", active, err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "exited with status") {
			t.Fatalf("terminated controller result: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
