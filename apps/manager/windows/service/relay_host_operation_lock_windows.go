//go:build windows

package main

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// Python's config.lock holds byte zero of operation.lock with msvcrt.locking.
// The native Host must acquire that same byte before opening its F writer:
// operation.lock -> native floor lock -> witness/F transaction.
var errWindowsRelayHostOperationLock = errors.New("Windows Relay Host operation lock is unavailable")

type windowsRelayHostOperationLease struct {
	file    windows.Handle
	control string
	parents windowsRelayLaunchDirectories
}

func (lease *windowsRelayHostOperationLease) close() error {
	if lease == nil || lease.file == 0 {
		return nil
	}
	var offset windows.Overlapped
	err := windows.UnlockFileEx(lease.file, 0, 1, 0, &offset)
	err = errors.Join(err, windows.CloseHandle(lease.file))
	lease.file = 0
	lease.parents.close()
	return err
}

// The selected root comes from the already running Manager service, never a
// caller-supplied path. Existing operation.lock is required: silently creating
// it during recovery would discard evidence of a partial Host installation.
func acquireWindowsRelayHostOperationLock(ctx context.Context, selectedRoot string) (*windowsRelayHostOperationLease, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errWindowsRelayHostOperationLock
	}
	if _, err := localWindowsRelaySystem(); err != nil || !windowsRelayExistingParkRoot(selectedRoot) {
		return nil, errWindowsRelayHostOperationLock
	}
	control := filepath.Join(selectedRoot, "var", "lib", "pawtalk-manager")
	parents, err := pinWindowsRelayLaunchDirectoriesWithControlWriteShare(control, true)
	if err != nil {
		return nil, errors.Join(errWindowsRelayHostOperationLock, err)
	}
	lease, err := lockWindowsRelayHostOperationFile(ctx, control, parents, windowsRelayFloorControlSecurity)
	if err != nil {
		parents.close()
		return nil, err
	}
	return lease, nil
}

// Split from service identity selection so native tests can exercise the exact
// file/byte lock on a disposable directory without granting LocalSystem to the
// test process. The caller transfers ownership of parents only on success.
func lockWindowsRelayHostOperationFile(ctx context.Context, control string,
	parents windowsRelayLaunchDirectories, verify func(windows.Handle) bool) (*windowsRelayHostOperationLease, error) {
	if ctx == nil || ctx.Err() != nil || len(parents) == 0 || verify == nil || !verify(parents[len(parents)-1]) {
		return nil, errWindowsRelayHostOperationLock
	}
	path := filepath.Join(control, "operation.lock")
	file, err := openWindowsRelayRetirementChild(parents[len(parents)-1], "operation.lock", false,
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, nil)
	if err != nil {
		return nil, errors.Join(errWindowsRelayHostOperationLock, err)
	}
	accepted := false
	defer func() {
		if !accepted {
			_ = windows.CloseHandle(file)
		}
	}()
	if _, exact := windowsRelayFinalLaunchPath(file, path, false); !exact || !verify(file) {
		return nil, errWindowsRelayHostOperationLock
	}
	if _, err := windowsRelayRetirementObject(file, false); err != nil {
		return nil, errors.Join(errWindowsRelayHostOperationLock, err)
	}
	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		var offset windows.Overlapped
		err := windows.LockFileEx(file, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
			0, 1, 0, &offset)
		if err == nil {
			if ctx.Err() != nil || !windowsRelayHostOperationMarker(file) || !verify(file) {
				_ = windows.UnlockFileEx(file, 0, 1, 0, &offset)
				return nil, errWindowsRelayHostOperationLock
			}
			if _, exact := windowsRelayFinalLaunchPath(file, path, false); !exact {
				_ = windows.UnlockFileEx(file, 0, 1, 0, &offset)
				return nil, errWindowsRelayHostOperationLock
			}
			accepted = true
			return &windowsRelayHostOperationLease{file: file, control: control, parents: parents}, nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errors.Join(errWindowsRelayHostOperationLock, err)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return nil, errors.Join(errWindowsRelayHostOperationLock, ctx.Err())
}

func windowsRelayHostOperationMarker(file windows.Handle) bool {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(file, &info) != nil || info.FileSizeHigh != 0 || info.FileSizeLow != 1 {
		return false
	}
	var marker [1]byte
	var read uint32
	return windows.ReadFile(file, marker[:], &read, nil) == nil && read == 1 && marker[0] == '0'
}
