package main

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const windowsRelayEnrollmentRecord = "pawtalk-relay-windows-enrollment-v1\n"

var (
	errWindowsRelayEnrollmentActive  = errors.New("ordinary Windows Server launch is disabled by Relay enrollment")
	errWindowsRelayEnrollmentInvalid = errors.New("Windows Relay enrollment record could not be verified")
)

func windowsRelayEnrollmentPath(root string) string {
	return filepath.Join(root, "var", "lib", "pawtalk-manager", "relay-windows-enrollment")
}

// An existing ancestor may not redirect a missing lookup away from the
// Manager's installation. Ordinary Community installations can have no record.
func windowsRelayEnrollmentParents(root string) (bool, error) {
	for _, path := range []string{root, filepath.Join(root, "var"), filepath.Join(root, "var", "lib"),
		filepath.Dir(windowsRelayEnrollmentPath(root))} {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return false, errors.Join(errWindowsRelayEnrollmentInvalid, err)
		}
		attributes, err := windows.GetFileAttributes(name)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		if err != nil || attributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
			return false, errors.Join(errWindowsRelayEnrollmentInvalid, err)
		}
	}
	return true, nil
}

func readWindowsRelayEnrollment(root string, expectedSIDs func(string) (*windows.SID, *windows.SID, error)) (bool, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return false, errors.Join(errWindowsRelayEnrollmentInvalid, err)
	}
	present, err := windowsRelayEnrollmentParents(root)
	if err != nil || !present {
		return false, err
	}
	name, err := windows.UTF16PtrFromString(windowsRelayEnrollmentPath(root))
	if err != nil {
		return false, errors.Join(errWindowsRelayEnrollmentInvalid, err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, errors.Join(errWindowsRelayEnrollmentInvalid, err)
	}
	defer windows.CloseHandle(handle)

	var info windows.ByHandleFileInformation
	var fs [16]uint16
	kind, err := windows.GetFileType(handle)
	if err != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil ||
		windows.UTF16ToString(fs[:]) != "NTFS" || windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.NumberOfLinks != 1 || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		info.FileSizeHigh != 0 || info.FileSizeLow != uint32(len(windowsRelayEnrollmentRecord)) {
		return false, errWindowsRelayEnrollmentInvalid
	}
	system, service, err := expectedSIDs(root)
	if err != nil || system == nil || service == nil || !windowsRelaySCMFenceSecurity(handle, system, service) {
		return false, errors.Join(errWindowsRelayEnrollmentInvalid, err)
	}
	var record [len(windowsRelayEnrollmentRecord)]byte
	var count uint32
	if err := windows.ReadFile(handle, record[:], &count, nil); err != nil ||
		count != uint32(len(record)) || string(record[:]) != windowsRelayEnrollmentRecord {
		return false, errors.Join(errWindowsRelayEnrollmentInvalid, err)
	}
	return true, nil
}

func windowsRelayEnrollmentSIDs(root string) (*windows.SID, *windows.SID, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, err
	}
	service, err := windowsRelayParkServiceSID(root)
	return system, service, err
}

func requireWindowsOrdinaryServerAdmission(root string) error {
	enrolled, err := readWindowsRelayEnrollment(root, windowsRelayEnrollmentSIDs)
	if err != nil {
		return err
	}
	if enrolled {
		return errWindowsRelayEnrollmentActive
	}
	return nil
}
