package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const windowsRelayRegistrationWait = 5 * time.Second
const windowsRelayRegistrationRootMarker = "pawtalk-manager-v1"

var (
	errWindowsRelayRegistration        = errors.New("Windows Relay registration lock could not be verified")
	errWindowsRelayRegistrationMissing = errors.New("PawTalk Windows installation has no registration lock anchor")
	errWindowsRelayManagedControl      = errors.New("Windows Server control is blocked while Relay enrollment is active or unverified")
)

type windowsRelayRegistrationLease struct {
	file        windows.Handle
	directories windowsRelayLaunchDirectories
}

func windowsRelayRegistrationPath(root string) string {
	return filepath.Join(root, ".pawtalk-manager-root")
}

func acquireWindowsRelayRegistration(ctx context.Context, root string) (*windowsRelayRegistrationLease, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, errors.Join(errWindowsRelayRegistration, err)
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || !strings.EqualFold(filepath.Dir(root), programData) {
		return nil, errors.Join(errWindowsRelayRegistration, err)
	}
	if _, err := windows.GetFileAttributes(wide(root)); errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil, errors.Join(errWindowsRelayRegistrationMissing, err)
	} else if err != nil {
		return nil, errors.Join(errWindowsRelayRegistration, err)
	}
	return lockWindowsRelayRegistrationFile(ctx, root, func(handle windows.Handle) bool {
		return windowsRelayReadOnlyParkDirectory(root) && windowsRelayRegistrationAnchorSecurity(handle)
	})
}

func windowsRelayRegistrationAnchorSecurity(handle windows.Handle) bool {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	return windowsRelayRegistrationDescriptorSecurity(descriptor)
}

func windowsRelayRegistrationDescriptorSecurity(descriptor *windows.SECURITY_DESCRIPTOR) bool {
	return windowsRelayReadOnlyDescriptorSecurity(descriptor, false)
}

func windowsRelayReadOnlyDescriptorSecurity(descriptor *windows.SECURITY_DESCRIPTOR, directory bool) bool {
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil ||
		(!owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) && !owner.IsWellKnown(windows.WinLocalSystemSid)) {
		return false
	}
	dacl := windowsRelayParkDACL(descriptor, 3)
	splitInheritedRead := false
	if dacl == nil {
		// NTFS can split the inheritable GRGX ACE installed by applySecurity
		// into an effective mapped read ACE and an inherit-only generic ACE.
		// Accept only that exact read-only expansion, never an extra grant.
		dacl = windowsRelayParkDACL(descriptor, 4)
		splitInheritedRead = dacl != nil
	}
	if dacl == nil {
		return false
	}
	var admin, system, local bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		if splitInheritedRead && i == 3 {
			ace, sid := readWindowsRelayParkACE(dacl, i,
				windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE|windows.INHERIT_ONLY_ACE)
			if ace == nil || !sid.IsWellKnown(windows.WinLocalServiceSid) ||
				ace.Mask != windows.GENERIC_READ|windows.GENERIC_EXECUTE {
				return false
			}
			continue
		}
		ace, sid := readWindowsRelayParkACE(dacl, i, 0)
		if ace == nil {
			ace, sid = readWindowsRelayParkACE(dacl, i, windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE)
		}
		if ace == nil {
			return false
		}
		switch {
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			if directory && ace.Header.AceFlags != windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE {
				return false
			}
			admin = ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			if directory && ace.Header.AceFlags != windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE {
				return false
			}
			system = ace.Mask == windowsRelayFileAllAccess || ace.Mask == windows.GENERIC_ALL
		case sid.IsWellKnown(windows.WinLocalServiceSid):
			if splitInheritedRead && ace.Header.AceFlags != 0 ||
				directory && !splitInheritedRead && ace.Header.AceFlags != windows.CONTAINER_INHERIT_ACE|windows.OBJECT_INHERIT_ACE {
				return false
			}
			local = ace.Mask == windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE ||
				ace.Mask == windows.GENERIC_READ|windows.GENERIC_EXECUTE
		default:
			return false
		}
	}
	return admin && system && local
}

func lockWindowsRelayRegistrationFile(ctx context.Context, root string, authorize func(windows.Handle) bool) (*windowsRelayRegistrationLease, error) {
	ctx, cancel := context.WithTimeout(ctx, windowsRelayRegistrationWait)
	defer cancel()
	directories, err := pinWindowsRelayLaunchDirectories(root)
	if err != nil {
		return nil, errors.Join(errWindowsRelayRegistration, err)
	}
	lease := &windowsRelayRegistrationLease{directories: directories}
	keep := false
	defer func() {
		if !keep {
			if lease.file != 0 {
				windows.CloseHandle(lease.file)
			}
			lease.directories.close()
		}
	}()
	path := windowsRelayRegistrationPath(root)
	file, err := windows.CreateFile(wide(path), windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, errors.Join(errWindowsRelayRegistrationMissing, err)
	}
	if err != nil {
		return nil, errors.Join(errWindowsRelayRegistration, err)
	}
	lease.file = file
	if _, exact := windowsRelayFinalLaunchPath(file, path, false); !exact || !validWindowsRelayRegistrationAnchor(file) ||
		authorize == nil || !authorize(file) {
		return nil, errWindowsRelayRegistration
	}
	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		// Lock a byte far past the immutable marker's EOF so existing
		// ownership checks can still read its entire contents.
		offset := windows.Overlapped{OffsetHigh: 1}
		err := windows.LockFileEx(file, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset)
		if err == nil {
			if err := ctx.Err(); err != nil {
				return nil, errors.Join(err, windows.UnlockFileEx(file, 0, 1, 0, &offset))
			}
			keep = true
			return lease, nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errors.Join(errWindowsRelayRegistration, err)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return nil, ctx.Err()
}

func validWindowsRelayRegistrationAnchor(file windows.Handle) bool {
	var info windows.ByHandleFileInformation
	var filesystem [16]uint16
	kind, err := windows.GetFileType(file)
	if err != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetVolumeInformationByHandle(file, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" || windows.GetFileInformationByHandle(file, &info) != nil ||
		info.FileSizeHigh != 0 || info.FileSizeLow != uint32(len(windowsRelayRegistrationRootMarker)) {
		return false
	}
	var marker [len(windowsRelayRegistrationRootMarker)]byte
	var read uint32
	return windows.ReadFile(file, marker[:], &read, nil) == nil && read == uint32(len(marker)) &&
		string(marker[:]) == windowsRelayRegistrationRootMarker
}

// LockFileEx releases the byte lock when its process ends. The next owner
// must still reconcile the durable enrollment intent under this interlock.
func (lease *windowsRelayRegistrationLease) close() error {
	if lease.file == 0 {
		return nil
	}
	offset := windows.Overlapped{OffsetHigh: 1}
	err := windows.UnlockFileEx(lease.file, 0, 1, 0, &offset)
	err = errors.Join(err, windows.CloseHandle(lease.file))
	lease.file = 0
	lease.directories.close()
	return err
}
