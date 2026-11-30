package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

// The trusted Windows owner holds the stopped-writer authority, exclusive
// enumeration of the borrowed payload object through return. The verifier
// pins both database paths before SQLite opens them in immutable mode. No
// payload path is opened, and this check does not change recovery authority.
func verifyRecoveredWindowsRelayRoom(ctx context.Context, dataDir, checkpoint string, payload windows.Handle,
	scope relaypolicy.FriendCodeScope, head relayHostAuthorityHead, checkpointDigest string, manifest io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !windowsRelayRecoveryLocalPath(dataDir) || !windowsRelayRecoveryLocalPath(checkpoint) ||
		!validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		!windowsRecoveredRelayPayload(payload, scope) {
		return errWindowsRelayAttachmentUnavailable
	}
	entries, err := readRecoveredRelayAttachmentManifest(manifest)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	restored := filepath.Join(dataDir, membershipDatabaseFile)
	pins, err := pinWindowsRelayRecoveryDatabases(restored, checkpoint)
	if err != nil {
		return err
	}
	defer pins.close()
	if err := verifyRecoveredRelayRoomMembership(ctx, restored, checkpoint,
		scope, head, checkpointDigest, entries); err != nil {
		return err
	}
	return verifyRecoveredWindowsRelayAttachmentEntries(ctx, payload, scope, entries)
}

func windowsRelayRecoveryLocalPath(path string) bool {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(volume) != 2 || volume[1] != ':' ||
		strings.Contains(path[len(volume):], ":") {
		return false
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	return err == nil && windows.GetDriveType(root) == windows.DRIVE_FIXED
}

type windowsRelayRecoveryPins []*os.File

func (pins windowsRelayRecoveryPins) close() {
	for index := len(pins) - 1; index >= 0; index-- {
		_ = pins[index].Close()
	}
}

func pinWindowsRelayRecoveryDatabases(restored, checkpoint string) (windowsRelayRecoveryPins, error) {
	if !windowsRelayRecoveryLocalPath(restored) || !windowsRelayRecoveryLocalPath(checkpoint) ||
		strings.EqualFold(restored, checkpoint) {
		return nil, errRelayRecoveredMembershipMismatch
	}
	var pins windowsRelayRecoveryPins
	seen := make(map[string]bool)
	for _, path := range []string{restored, checkpoint} {
		var components []string
		for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
			components = append(components, dir)
			if filepath.Dir(dir) == dir {
				break
			}
		}
		for index := len(components) - 1; index >= 0; index-- {
			dir := components[index]
			if seen[dir] {
				continue
			}
			file, err := openWindowsRelayPinnedObject(dir, true)
			if err != nil {
				pins.close()
				return nil, errors.Join(errRelayRecoveredMembershipMismatch, err)
			}
			pins = append(pins, file)
			seen[dir] = true
		}
		file, err := openWindowsRelayPinnedObject(path, false)
		if err != nil {
			pins.close()
			return nil, errors.Join(errRelayRecoveredMembershipMismatch, err)
		}
		pins = append(pins, file)
	}
	return pins, nil
}

func windowsRecoveredRelayPayload(payload windows.Handle, scope relaypolicy.FriendCodeScope) bool {
	if payload == 0 || payload == windows.InvalidHandle ||
		!windowsRelayPayloadMatchesScope(payload, relayHostBinding{RelayID: scope.RelayID, Generation: scope.GenerationID}) {
		return false
	}
	kind, err := windows.GetFileType(payload)
	if err != nil || kind != windows.FILE_TYPE_DISK {
		return false
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(payload, &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	var filesystem [16]uint16
	if err := windows.GetVolumeInformationByHandle(payload, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))); err != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" {
		return false
	}
	// As with installed state, require a fixed local drive. An NTFS name alone
	// does not identify the transport. The resolved name is only diagnostic
	// identity and is never used to open the directory or any payload bytes.
	var resolved [32768]uint16
	length, err := windows.GetFinalPathNameByHandle(payload, &resolved[0], uint32(len(resolved)), 0)
	if err != nil || length == 0 || length >= uint32(len(resolved)) {
		return false
	}
	path, ok := strings.CutPrefix(windows.UTF16ToString(resolved[:length]), `\\?\`)
	volume := filepath.VolumeName(path)
	if !ok || !filepath.IsAbs(path) || len(volume) != 2 || volume[1] != ':' {
		return false
	}
	root, err := windows.UTF16PtrFromString(volume + `\`)
	return err == nil && windows.GetDriveType(root) == windows.DRIVE_FIXED
}

func verifyRecoveredWindowsRelayAttachmentEntries(ctx context.Context, payload windows.Handle,
	scope relaypolicy.FriendCodeScope, entries []relayAttachmentCheckpointEntry) error {
	checkInventory := func() error {
		return matchRelayAttachmentCheckpointNames(entries, func(visit func(string) error) error {
			var owned windows.Handle
			process := windows.CurrentProcess()
			if err := windows.DuplicateHandle(process, payload, process, &owned, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
				return err
			}
			directory := os.NewFile(uintptr(owned), "recovered-relay-attachments")
			return errors.Join(scanRelayAttachmentCheckpointNames(ctx, directory, visit), directory.Close())
		})
	}
	if err := checkInventory(); err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		file, err := openWindowsRelayAttachmentFile(payload, entry.ID, windows.GENERIC_READ, windows.FILE_OPEN)
		if err != nil {
			return err
		}
		if err := errors.Join(verifyRelayAttachment(ctx, file, entry.reservation(scope)), file.Close()); err != nil {
			return err
		}
	}
	return checkInventory()
}
