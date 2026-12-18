//go:build windows

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureWindowsRelayHostOperation(t *testing.T, marker []byte) (string, windowsRelayLaunchDirectories) {
	t.Helper()
	root := windowsRelayQualifiedTestDirectory(t)
	control := filepath.Join(root, "control")
	if err := os.Mkdir(control, 0700); err != nil {
		t.Fatal(err)
	}
	if marker != nil {
		path := filepath.Join(control, "operation.lock")
		if err := os.WriteFile(path, marker, 0600); err != nil {
			t.Fatal(err)
		}
	}
	parents, err := pinWindowsRelayLaunchDirectories(control)
	if err != nil {
		t.Fatal(err)
	}
	return control, parents
}

func TestWindowsRelayHostOperationLockIsExclusiveAndReopenable(t *testing.T) {
	control, parents := fixtureWindowsRelayHostOperation(t, []byte("0"))
	first, err := lockWindowsRelayHostOperationFile(t.Context(), control, parents, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	// The lease owns the first directory pin until it releases the byte lock.
	secondParents, err := pinWindowsRelayLaunchDirectories(control)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	second, err := lockWindowsRelayHostOperationFile(ctx, control, secondParents, testWindowsRelayFloorOwner)
	secondParents.close()
	if second != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("concurrent Host operation entered: %v", err)
	}
	if err := first.close(); err != nil {
		t.Fatal(err)
	}
	thirdParents, err := pinWindowsRelayLaunchDirectories(control)
	if err != nil {
		t.Fatal(err)
	}
	third, err := lockWindowsRelayHostOperationFile(t.Context(), control, thirdParents, testWindowsRelayFloorOwner)
	if err != nil {
		thirdParents.close()
		t.Fatal(err)
	}
	if err := third.close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsRelayHostOperationLeaseAllowsDurableControlFlush(t *testing.T) {
	control, ordinaryPins := fixtureWindowsRelayHostOperation(t, []byte("0"))
	ordinaryPins.close()
	parents, err := pinWindowsRelayLaunchDirectoriesWithControlWriteShare(control, true)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := lockWindowsRelayHostOperationFile(t.Context(), control, parents, testWindowsRelayFloorOwner)
	if err != nil {
		parents.close()
		t.Fatal(err)
	}
	defer lease.close()
	if err := windowsRelayCapacityFlushControl(lease); err != nil {
		t.Fatalf("pinned Host control directory could not be flushed: %v", err)
	}
}

func TestWindowsRelayHostOperationPrimesNativeFloorLockBeforeCutover(t *testing.T) {
	control, ordinaryPins := fixtureWindowsRelayHostOperation(t, []byte("0"))
	ordinaryPins.close()
	parents, err := pinWindowsRelayLaunchDirectoriesWithControlWriteShare(control, true)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := lockWindowsRelayHostOperationFile(t.Context(), control, parents, testWindowsRelayFloorOwner)
	if err != nil {
		parents.close()
		t.Fatal(err)
	}
	defer lease.close()
	writer, err := openWindowsRelayFloorDirectory(lease.control, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	writer.close()
	if _, err := os.Stat(filepath.Join(control, "relay-floor-write.lock")); err != nil {
		t.Fatal(err)
	}
	existing, err := openWindowsRelayFloorDirectoryExisting(lease.control, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	existing.close()
}

func TestWindowsRelayHostOperationLockRejectsMissingOrChangedMarker(t *testing.T) {
	for _, variant := range []struct {
		name   string
		marker []byte
	}{
		{"missing", nil}, {"empty", []byte{}}, {"foreign", []byte("x")}, {"long", []byte("00")},
	} {
		t.Run(variant.name, func(t *testing.T) {
			control, parents := fixtureWindowsRelayHostOperation(t, variant.marker)
			defer parents.close()
			lease, err := lockWindowsRelayHostOperationFile(t.Context(), control, parents, testWindowsRelayFloorOwner)
			if lease != nil || err == nil {
				t.Fatal("accepted missing or altered operation lock marker")
			}
		})
	}
}

func TestWindowsRelayHostOperationLockConflictsWithPythonManager(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("Python is unavailable for native msvcrt interop")
	}
	control, parents := fixtureWindowsRelayHostOperation(t, []byte("0"))
	lease, err := lockWindowsRelayHostOperationFile(t.Context(), control, parents, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	script := "import msvcrt,sys; f=open(sys.argv[1],'a+b'); f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)"
	command := func() error {
		cmd := exec.Command(python, "-c", script, filepath.Join(control, "operation.lock"))
		return cmd.Run()
	}
	if err := command(); err == nil {
		t.Fatal("Python acquired operation.lock while native Host held byte zero")
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	if err := command(); err != nil {
		t.Fatalf("Python could not acquire operation.lock after native release: %v", err)
	}
}

func TestWindowsRelayHostOperationLockWaitsForPythonManager(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("Python is unavailable for native msvcrt interop")
	}
	control, parents := fixtureWindowsRelayHostOperation(t, []byte("0"))
	defer func() {
		if parents != nil {
			parents.close()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	script := "import msvcrt,sys; f=open(sys.argv[1],'a+b'); f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1); print('locked',flush=True); sys.stdin.buffer.read(1); f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)"
	cmd := exec.CommandContext(ctx, python, "-u", "-c", script, filepath.Join(control, "operation.lock"))
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = input.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	ready, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || strings.TrimSpace(ready) != "locked" {
		t.Fatalf("Python did not acquire the byte lock: %q, %v", ready, err)
	}
	wait, stop := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer stop()
	lease, err := lockWindowsRelayHostOperationFile(wait, control, parents, testWindowsRelayFloorOwner)
	if lease != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("native Host entered during Python Manager operation: %v", err)
	}
	if _, err := input.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	// This acquisition transfers the directory pin to the lease.
	lease, err = lockWindowsRelayHostOperationFile(t.Context(), control, parents, testWindowsRelayFloorOwner)
	if err != nil {
		t.Fatal(err)
	}
	parents = nil
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
}
