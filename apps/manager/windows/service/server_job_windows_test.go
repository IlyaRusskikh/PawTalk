package main

import (
	"context"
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
	"unsafe"

	"golang.org/x/sys/windows"
)

const serverJobFixtureRole = "PAWTALK_TEST_SERVER_JOB_ROLE"
const serverJobFixtureMarker = "PAWTALK_TEST_SERVER_JOB_MARKER"
const serverJobFixtureFence = "PAWTALK_TEST_SERVER_JOB_FENCE_HANDLE"

func TestWindowsRecoveredCommunityFenceFixture(t *testing.T) {
	role := os.Getenv(serverJobFixtureRole)
	if role != "recovered-controller" && role != "recovered-writer" {
		t.Skip("helper for the isolated Windows Job fence fixture")
	}
	raw := os.Getenv(serverJobFixtureFence)
	value, err := strconv.ParseUint(raw, 10, strconv.IntSize)
	if err != nil || value == 0 {
		t.Fatal("invalid inherited fixture handle")
	}
	handle := windows.Handle(value)
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil || info.NumberOfLinks != 1 {
		t.Fatalf("fixture fence was not inherited: %v", err)
	}
	if role == "recovered-controller" {
		child := exec.Command(executable(), "-test.run", "^TestWindowsRecoveredCommunityFenceFixture$")
		child.Env = append(os.Environ(), serverJobFixtureRole+"=recovered-writer")
		child.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(handle)}}
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		if err := child.Process.Release(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Second)
		return
	}
	marker := os.Getenv(serverJobFixtureMarker)
	if err := os.WriteFile(marker+".tmp", []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(marker+".tmp", marker); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Second)
}

func TestWindowsRecoveredCommunityFenceOutlivesItsController(t *testing.T) {
	dir := t.TempDir()
	path := wide(filepath.Join(dir, "relay-windows-launch.lock"))
	fence, err := windows.CreateFile(path, windows.GENERIC_READ, 0, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if fence != 0 {
			windows.CloseHandle(fence)
		}
	}()
	inherited, err := duplicateWindowsRelayRecoveryFence(fence)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if inherited != 0 {
			windows.CloseHandle(inherited)
		}
	}()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	defer drainWindowsServerJob(job, 2*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	marker := filepath.Join(dir, "writer ready")
	command := exec.Command(executable(), "-test.run", "^TestWindowsRecoveredCommunityFenceFixture$")
	command.Env = append(os.Environ(), serverJobFixtureRole+"=recovered-controller", serverJobFixtureMarker+"="+marker,
		serverJobFixtureFence+"="+strconv.FormatUint(uint64(inherited), 10))
	command.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(inherited)}}
	type controllerHandle struct {
		handle windows.Handle
		err    error
	}
	controllerReady := make(chan controllerHandle, 1)
	controllerDone := make(chan error, 1)
	go func() {
		controllerDone <- runWindowsServerJobCommandObserved(ctx, command, job, func(controller windows.Handle) {
			var handle windows.Handle
			current := windows.CurrentProcess()
			err := windows.DuplicateHandle(current, controller, current, &handle, windows.PROCESS_TERMINATE, false, 0)
			controllerReady <- controllerHandle{handle, err}
		})
	}()
	var controller controllerHandle
	select {
	case controller = <-controllerReady:
	case err := <-controllerDone:
		t.Fatalf("controller could not start: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if controller.err != nil {
		t.Fatal(controller.err)
	}
	defer windows.CloseHandle(controller.handle)
	windows.CloseHandle(inherited)
	inherited = 0
	windows.CloseHandle(fence)
	fence = 0
	var writer windows.Handle
	for {
		body, err := os.ReadFile(marker)
		if err == nil {
			pid, err := strconv.ParseUint(string(body), 10, 32)
			if err != nil {
				t.Fatal(err)
			}
			writer, err = windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(writer)
			if state, err := windows.WaitForSingleObject(writer, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
				t.Fatalf("writer failed to start: %d %v", state, err)
			}
			break
		}
		// The writer publishes the marker with Rename. On NTFS, a reader
		// racing that rename may briefly get a sharing violation rather than
		// ENOENT. Keep the existing deadline and verify the PID after reading.
		if !os.IsNotExist(err) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}
	if err := windows.TerminateProcess(controller.handle, 17); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-controllerDone:
		if err == nil || !strings.Contains(err.Error(), "exited with status 17") {
			t.Fatalf("expected forced controller termination: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if state, err := windows.WaitForSingleObject(writer, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("writer did not survive controller exit: %d %v", state, err)
	}
	probe, err := windows.CreateFile(path, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if err == nil {
			windows.CloseHandle(probe)
		}
		t.Fatalf("a second writer acquired the fence: %v", err)
	}
	if err := drainWindowsServerJob(job, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if state, err := windows.WaitForSingleObject(writer, 3000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("writer exit did not follow Job drain: %d %v", state, err)
	}
	// Job accounting can reach zero before the kernel releases the writer's
	// file object. Reopening is the authoritative fence acknowledgement.
	for {
		probe, err = windows.CreateFile(path, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			windows.CloseHandle(probe)
			break
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || ctx.Err() != nil {
			t.Fatalf("exited writer did not release the fence: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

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
		} else if !os.IsNotExist(err) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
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
