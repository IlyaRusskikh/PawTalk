package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// The Manager supplies the stopped, selected room. Hold the room and database
// objects while SQLite reads them; a rename or reparse-point swap cannot make
// the proof refer to a different file during the export.
func pinRelayDenyBootstrapSource(dataDir, path string) (func(), error) {
	return pinRelayBootstrapSource(dataDir, path, windows.FILE_SHARE_READ)
}

// A stopped migration must write the same pinned SQLite object. Permit its
// SQLite handle to open for writing while still forbidding rename/deletion;
// the read-only export/plan pin retains its narrower sharing mode.
func pinRelayMigrationCommitSource(dataDir, path string) (func(), error) {
	return pinRelayBootstrapSource(dataDir, path, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
}

func pinRelayBootstrapSource(dataDir, path string, share uint32) (func(), error) {
	if !filepath.IsAbs(dataDir) || filepath.Clean(path) != filepath.Join(dataDir, membershipDatabaseFile) {
		return nil, fmt.Errorf("bootstrap room path: %w", errRelayServerAuthorityMismatch)
	}
	visible, err := os.Lstat(dataDir)
	if err != nil || !visible.IsDir() || visible.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("bootstrap room identity: %w", errRelayServerAuthorityMismatch)
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(visible, actual) {
		_ = root.Close()
		return nil, fmt.Errorf("bootstrap room handle: %w", errRelayServerAuthorityMismatch)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	pin, err := windows.CreateFile(name, windows.GENERIC_READ|windows.READ_CONTROL,
		share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("bootstrap database pin: %w", err)
	}
	file := os.NewFile(uintptr(pin), path)
	byHandle := windows.ByHandleFileInformation{}
	kind, kindErr := windows.GetFileType(pin)
	object, objectErr := file.Stat()
	current, currentErr := os.Lstat(path)
	if kindErr != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetFileInformationByHandle(pin, &byHandle) != nil || byHandle.NumberOfLinks != 1 ||
		byHandle.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 ||
		objectErr != nil || currentErr != nil || !current.Mode().IsRegular() || !os.SameFile(object, current) {
		_ = file.Close()
		_ = root.Close()
		return nil, fmt.Errorf("bootstrap database identity: %w", errRelayServerAuthorityMismatch)
	}
	return func() { _ = file.Close(); _ = root.Close() }, nil
}
