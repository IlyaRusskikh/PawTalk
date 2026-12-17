//go:build windows

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Isolated EAR-23 NTFS primitive. No production caller is allowed until the
// installed Manager, F lineage and service identity have been qualified.
var errWindowsRelayFloorAtomic = errors.New("Windows Relay floor writer is not qualified")

const windowsRelayFloorFilename = "relay-recovery-floor.json"
const windowsRelayFloorMaxBytes = 64 << 10

type windowsRelayFloorDirectory struct {
	path     string
	parents  windowsRelayLaunchDirectories
	handle   windows.Handle
	lock     windows.Handle
	verify   func(windows.Handle) bool
	writable bool
}

func openWindowsRelayFloorDirectory(path string, verify func(windows.Handle) bool) (_ *windowsRelayFloorDirectory, result error) {
	return openWindowsRelayFloorDirectoryMode(path, verify, true, true)
}

// After activation a missing lock is recovery evidence. The ordinary Host
// writer must never recreate it while opening an existing F authority.
func openWindowsRelayFloorDirectoryExisting(path string, verify func(windows.Handle) bool) (_ *windowsRelayFloorDirectory, result error) {
	return openWindowsRelayFloorDirectoryMode(path, verify, true, false)
}

// Inspection must not create recovery evidence or open a write-capable handle.
// The existing exclusive lock file serializes this snapshot with native writes.
func openWindowsRelayFloorDirectoryReadOnly(path string, verify func(windows.Handle) bool) (_ *windowsRelayFloorDirectory, result error) {
	return openWindowsRelayFloorDirectoryMode(path, verify, false, false)
}

func openWindowsRelayFloorDirectoryMode(path string, verify func(windows.Handle) bool, writable, createLock bool) (_ *windowsRelayFloorDirectory, result error) {
	path, local := windowsRelayLocalLaunchPath(path)
	if !local || verify == nil {
		return nil, errWindowsRelayFloorAtomic
	}
	parents, err := pinWindowsRelayLaunchDirectories(filepath.Dir(path))
	if err != nil {
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	dir := &windowsRelayFloorDirectory{path: path, parents: parents, verify: verify, writable: writable}
	defer func() {
		if result != nil {
			dir.close()
		}
	}()
	access := uint32(windows.GENERIC_READ | windows.READ_CONTROL)
	if writable {
		access |= windows.GENERIC_WRITE
	}
	dir.handle, err = windows.CreateFile(wide(path), access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if _, exact := windowsRelayFinalLaunchPath(dir.handle, path, true); !exact {
		return nil, errWindowsRelayFloorAtomic
	}
	if _, err := windowsRelayRetirementObject(dir.handle, true); err != nil || !verify(dir.handle) {
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	lockPath := filepath.Join(path, "relay-floor-write.lock")
	lockAccess := uint32(windows.GENERIC_READ | windows.READ_CONTROL)
	creation := uint32(windows.OPEN_EXISTING)
	if writable {
		lockAccess |= windows.GENERIC_WRITE
		if createLock {
			creation = windows.OPEN_ALWAYS
		}
	}
	dir.lock, err = windows.CreateFile(wide(lockPath), lockAccess, 0, nil, creation,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if _, exact := windowsRelayFinalLaunchPath(dir.lock, lockPath, false); !exact {
		return nil, errWindowsRelayFloorAtomic
	}
	if _, err := windowsRelayRetirementObject(dir.lock, false); err != nil || !verify(dir.lock) {
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if writable {
		if err := windows.FlushFileBuffers(dir.lock); err != nil {
			return nil, errors.Join(errWindowsRelayFloorAtomic, err)
		}
		if err := windows.FlushFileBuffers(dir.handle); err != nil {
			return nil, errors.Join(errWindowsRelayFloorAtomic, err)
		}
	}
	return dir, nil
}

func (dir *windowsRelayFloorDirectory) close() {
	if dir == nil {
		return
	}
	if dir.lock != 0 && dir.lock != windows.InvalidHandle {
		_ = windows.CloseHandle(dir.lock)
	}
	if dir.handle != 0 && dir.handle != windows.InvalidHandle {
		_ = windows.CloseHandle(dir.handle)
	}
	dir.lock, dir.handle = 0, 0
	dir.parents.close()
}

// Matches the protected Manager control tree, where LocalService can inspect
// recovery state but cannot alter it. The data-tree verifier is deliberately
// unsuitable here because it grants LocalService write access.
func windowsRelayFloorControlSecurity(handle windows.Handle) bool {
	security, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := security.Owner()
	if err != nil || owner == nil || (!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) &&
		!owner.IsWellKnown(windows.WinLocalSystemSid)) {
		return false
	}
	return windowsRelayFloorControlDescriptor(security)
}

func windowsRelayFloorControlDescriptor(security *windows.SECURITY_DESCRIPTOR) bool {
	dacl := windowsRelayParkDACL(security, 3)
	if dacl == nil {
		return false
	}
	var system, administrators, localService bool
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		ace, sid := readWindowsRelayParkACE(dacl, index, 0)
		if ace == nil {
			ace, sid = readWindowsRelayParkACE(dacl, index, windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE)
		}
		if ace == nil || sid == nil {
			return false
		}
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			system = ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			administrators = ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinLocalServiceSid):
			localService = ace.Mask == windows.GENERIC_READ|windows.GENERIC_EXECUTE ||
				ace.Mask == windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE
		default:
			return false
		}
	}
	return system && administrators && localService
}

func (dir *windowsRelayFloorDirectory) readCurrent() ([]byte, error) {
	path := filepath.Join(dir.path, windowsRelayFloorFilename)
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, false); !exact {
		_ = windows.CloseHandle(handle)
		return nil, errWindowsRelayFloorAtomic
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil || !dir.verify(handle) {
		_ = windows.CloseHandle(handle)
		return nil, errors.Join(errWindowsRelayFloorAtomic, err)
	}
	file := os.NewFile(uintptr(handle), path)
	data, readErr := io.ReadAll(io.LimitReader(file, windowsRelayFloorMaxBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) > windowsRelayFloorMaxBytes {
		return nil, errors.Join(errWindowsRelayFloorAtomic, readErr, closeErr)
	}
	return data, nil
}

// A zero expected hash means the F file must be absent. All failures leave
// the caller in quarantine; an ambiguous replacement is never acknowledged.
func (dir *windowsRelayFloorDirectory) writeCAS(expected [32]byte, replacement []byte) error {
	if dir == nil || !dir.writable || dir.handle == 0 || dir.lock == 0 || len(replacement) == 0 || len(replacement) > windowsRelayFloorMaxBytes {
		return errWindowsRelayFloorAtomic
	}
	prior, err := dir.readCurrent()
	if err != nil {
		return err
	}
	if prior == nil {
		if expected != [32]byte{} {
			return errWindowsRelayFloorAtomic
		}
	} else if sha256.Sum256(prior) != expected {
		return errWindowsRelayFloorAtomic
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	tempPath := filepath.Join(dir.path, ".relay-floor-"+hex.EncodeToString(random[:])+".tmp")
	handle, err := windows.CreateFile(wide(tempPath), windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL,
		0, nil, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	defer func() { _ = os.Remove(tempPath) }()
	if _, exact := windowsRelayFinalLaunchPath(handle, tempPath, false); !exact {
		_ = windows.CloseHandle(handle)
		return errWindowsRelayFloorAtomic
	}
	if _, err := windowsRelayRetirementObject(handle, false); err != nil || !dir.verify(handle) {
		_ = windows.CloseHandle(handle)
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	file := os.NewFile(uintptr(handle), tempPath)
	count, writeErr := file.Write(replacement)
	if writeErr == nil && count == len(replacement) {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || count != len(replacement) {
		return errors.Join(errWindowsRelayFloorAtomic, writeErr, closeErr)
	}
	if err := windows.FlushFileBuffers(dir.handle); err != nil {
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if err := windows.MoveFileEx(wide(tempPath), wide(filepath.Join(dir.path, windowsRelayFloorFilename)),
		windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	if err := windows.FlushFileBuffers(dir.handle); err != nil {
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	committed, err := dir.readCurrent()
	if err != nil || string(committed) != string(replacement) {
		return errors.Join(errWindowsRelayFloorAtomic, err)
	}
	return nil
}
