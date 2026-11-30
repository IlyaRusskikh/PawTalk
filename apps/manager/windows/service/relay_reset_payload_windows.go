package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errWindowsRelayRetirement = errors.New("Windows Relay payload retirement could not be verified")

const windowsRelayRetirementLimit = 4096

type windowsRelayRetirementIdentity struct {
	Volume uint32 `json:"volume"`
	File   uint64 `json:"file"`
}

type windowsRelayRetirementScope struct {
	Project, Volume, Proposal, Operation, RestoreOperation   string
	PreviousRelayID, PreviousGeneration, RelayID, Generation string
	Room                                                     windowsRelayRetirementIdentity
}

type windowsRelayRetirementIntent struct {
	Version int                               `json:"version"`
	Scope   windowsRelayRetirementScope       `json:"scope"`
	Control windowsRelayRetirementIdentity    `json:"control"`
	Fence   windowsRelayRetirementIdentity    `json:"fence"`
	Old     [2]windowsRelayRetirementIdentity `json:"old"`
}

type windowsRelayRetirementSlot struct {
	parent             windows.Handle
	old, next, retired string
}

type windowsRelayPayloadRetirement struct {
	root, roomPath                 string
	scope                          windowsRelayRetirementScope
	control, room, fence           windows.Handle
	controlIdentity, fenceIdentity windowsRelayRetirementIdentity
	ancestors                      windowsRelayLaunchDirectories
	journal                        string
	slots                          [2]windowsRelayRetirementSlot
	current                        func() error
	access                         windowsRelayRetirementAccess
}

type windowsRelayRetirementAccess struct {
	control, room, journal func(windows.Handle) bool
	journalSecurity        *windows.SECURITY_DESCRIPTOR
}

// The recovery owner supplies the exact stopped launch fence and an authority
// check for the same confirmed proposal. This primitive does not authorize or
// finalize any SQL or Host Anchor transition.
func openWindowsRelayPayloadRetirement(root string, fence windows.Handle, scope windowsRelayRetirementScope,
	current func() error, access windowsRelayRetirementAccess) (_ *windowsRelayPayloadRetirement, result error) {
	localRoot, local := windowsRelayLocalLaunchPath(root)
	if !local || localRoot != root || !scope.valid() || current == nil || access.control == nil || access.room == nil ||
		access.journal == nil || access.journalSecurity == nil || !windowsRelayRetirementFence(root, fence) {
		return nil, errWindowsRelayRetirement
	}
	if err := current(); err != nil {
		return nil, err
	}
	lease := &windowsRelayPayloadRetirement{root: root, scope: scope, current: current, access: access}
	defer func() {
		if result != nil {
			lease.close()
		}
	}()
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	room := filepath.Join(root, "var", "lib", "pawtalk-data", scope.Volume)
	var err error
	currentProcess := windows.CurrentProcess()
	if err := windows.DuplicateHandle(currentProcess, fence, currentProcess, &lease.fence, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	lease.control, err = lease.pinParent(control, access.control)
	if err != nil {
		return nil, err
	}
	lease.room, err = lease.pinParent(room, access.room)
	if err != nil {
		return nil, err
	}
	lease.roomPath = room
	if !windowsRelayRetirementFence(root, lease.fence) {
		return nil, errWindowsRelayRetirement
	}
	lease.controlIdentity, err = windowsRelayRetirementObject(lease.control, true)
	if err != nil {
		return nil, err
	}
	lease.fenceIdentity, err = windowsRelayRetirementObject(lease.fence, false)
	if err != nil || lease.fenceIdentity.Volume != lease.controlIdentity.Volume {
		return nil, errors.Join(errWindowsRelayRetirement, err)
	}
	key := sha256.Sum256([]byte(strings.Join([]string{scope.Project, scope.Volume, scope.PreviousRelayID, scope.PreviousGeneration}, ":")))
	previous := hex.EncodeToString(key[:])
	lease.journal = "relay-retirement-" + previous + ".json"
	lease.slots = [2]windowsRelayRetirementSlot{
		{lease.room, "relay-payload-" + scope.PreviousRelayID + "-" + scope.PreviousGeneration,
			"relay-payload-" + scope.RelayID + "-" + scope.Generation, "relay-retired-attachments-" + previous},
		{lease.control, windowsRelayBrokerLeaf(scope.PreviousRelayID, scope.PreviousGeneration, scope.Volume),
			windowsRelayBrokerLeaf(scope.RelayID, scope.Generation, scope.Volume), "relay-retired-broker-" + previous},
	}
	if err := lease.checkRoom(); err != nil {
		return nil, err
	}
	return lease, nil
}

func (scope windowsRelayRetirementScope) valid() bool {
	return strings.HasPrefix(scope.Project, "pawtalk-") && windowsRelayLaunchHex(strings.TrimPrefix(scope.Project, "pawtalk-"), 12) &&
		validWindowsRelayPlanVolume(scope.Project, scope.Volume) && scope.Room.File != 0 &&
		(scope.Volume == scope.Project && scope.RestoreOperation == "" || scope.Volume != scope.Project && windowsRelayLaunchHex(scope.RestoreOperation, 64)) &&
		windowsRelayLaunchHex(scope.Proposal, 64) && windowsRelayLaunchHex(scope.Operation, 64) &&
		windowsRelayLaunchHex(scope.PreviousRelayID, 64) && windowsRelayLaunchHex(scope.PreviousGeneration, 64) &&
		windowsRelayLaunchHex(scope.RelayID, 64) && windowsRelayLaunchHex(scope.Generation, 64) && scope.PreviousGeneration != scope.Generation
}

func (lease *windowsRelayPayloadRetirement) pinParent(path string, authorize func(windows.Handle) bool) (windows.Handle, error) {
	parents, err := pinWindowsRelayLaunchDirectories(filepath.Dir(path))
	if err != nil {
		return 0, err
	}
	lease.ancestors = append(lease.ancestors, parents...)
	handle, err := windows.CreateFile(wide(path), windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_WRITE_THROUGH, 0)
	if err != nil {
		return 0, err
	}
	if _, exact := windowsRelayFinalLaunchPath(handle, path, true); !exact || !authorize(handle) {
		windows.CloseHandle(handle)
		return 0, errWindowsRelayRetirement
	}
	return handle, nil
}

func (lease *windowsRelayPayloadRetirement) close() {
	for _, handle := range []windows.Handle{lease.room, lease.control, lease.fence} {
		if handle != 0 {
			_ = windows.CloseHandle(handle)
		}
	}
	lease.room, lease.control, lease.fence = 0, 0, 0
	lease.ancestors.close()
}

func windowsRelayRetirementFence(root string, fence windows.Handle) bool {
	if fence == 0 || fence == windows.InvalidHandle {
		return false
	}
	path := windowsRelayParkFencePath(root)
	if _, exact := windowsRelayFinalLaunchPath(fence, path, false); !exact {
		return false
	}
	// An attribute-only handle is insufficient. Opening the existing path for
	// read access must fail while the enrolled stopped owner holds its fence.
	other, err := windows.CreateFile(wide(path), windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == nil {
		windows.CloseHandle(other)
	}
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

func windowsRelayRetirementObject(handle windows.Handle, directory bool) (windowsRelayRetirementIdentity, error) {
	var info windows.ByHandleFileInformation
	var filesystem [16]uint16
	if kind, err := windows.GetFileType(handle); err != nil || kind != windows.FILE_TYPE_DISK ||
		windows.GetFileInformationByHandle(handle, &info) != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory || (!directory && info.NumberOfLinks != 1) ||
		(info.FileIndexHigh == 0 && info.FileIndexLow == 0) ||
		windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))) != nil ||
		windows.UTF16ToString(filesystem[:]) != "NTFS" {
		return windowsRelayRetirementIdentity{}, errWindowsRelayRetirement
	}
	return windowsRelayRetirementIdentity{info.VolumeSerialNumber, uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)}, nil
}

func openWindowsRelayRetirementChild(parent windows.Handle, name string, directory bool, access, share, disposition uint32,
	security *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	value, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: value, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE, SecurityDescriptor: security}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	options := uint32(windows.FILE_NON_DIRECTORY_FILE)
	if directory {
		options = windows.FILE_DIRECTORY_FILE
	}
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, access|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, &attributes, &windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL,
		share, disposition, options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_WRITE_THROUGH, 0, 0)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return 0, os.ErrNotExist
	}
	if err != nil {
		return 0, err
	}
	return handle, nil
}

func windowsRelayRetirementDirectory(parent windows.Handle, name string, access uint32) (windows.Handle, windowsRelayRetirementIdentity, error) {
	handle, err := openWindowsRelayRetirementChild(parent, name, true, access|windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, nil)
	if errors.Is(err, os.ErrNotExist) {
		return 0, windowsRelayRetirementIdentity{}, nil
	}
	if err != nil {
		return 0, windowsRelayRetirementIdentity{}, err
	}
	identity, err := windowsRelayRetirementObject(handle, true)
	if err != nil {
		windows.CloseHandle(handle)
		return 0, windowsRelayRetirementIdentity{}, err
	}
	return handle, identity, nil
}

func windowsRelayRetirementRename(handle, parent windows.Handle, leaf string) error {
	var target struct {
		replace byte
		root    windows.Handle
		length  uint32
		name    [160]uint16
	}
	if len(leaf) == 0 || len(leaf) >= len(target.name) {
		return errWindowsRelayRetirement
	}
	target.root, target.length = parent, uint32(len(leaf)*2)
	for i, ascii := range leaf {
		if ascii > 127 {
			return errWindowsRelayRetirement
		}
		target.name[i] = uint16(ascii)
	}
	return windows.NtSetInformationFile(handle, &windows.IO_STATUS_BLOCK{}, (*byte)(unsafe.Pointer(&target)),
		uint32(unsafe.Sizeof(target)), windows.FileRenameInformation)
}

func readWindowsRelayRetirementEvidence(parent windows.Handle, name string, limit int64, authorize func(windows.Handle) bool) ([]byte, error) {
	handle, err := openWindowsRelayRetirementChild(parent, name, false, windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ, windows.FILE_OPEN, nil)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), name)
	defer file.Close()
	if _, err := windowsRelayRetirementObject(handle, false); err != nil || !authorize(handle) {
		return nil, errors.Join(errWindowsRelayRetirement, err)
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.Join(errWindowsRelayRetirement, err)
	}
	return raw, nil
}

func (lease *windowsRelayPayloadRetirement) readIntent() (windowsRelayRetirementIntent, []byte, error) {
	var intent windowsRelayRetirementIntent
	raw, err := readWindowsRelayRetirementEvidence(lease.control, lease.journal, windowsRelayRetirementLimit, lease.access.journal)
	if err != nil {
		return intent, nil, err
	}
	if json.Unmarshal(raw, &intent) != nil {
		return intent, nil, errWindowsRelayRetirement
	}
	canonical, err := json.Marshal(intent)
	if err != nil || !bytes.Equal(raw, canonical) || intent.Version != 1 || intent.Scope != lease.scope ||
		intent.Control != lease.controlIdentity || intent.Fence != lease.fenceIdentity ||
		(intent.Old[0] != (windowsRelayRetirementIdentity{}) && (intent.Old[0].File == 0 || intent.Old[0].Volume != lease.scope.Room.Volume)) ||
		(intent.Old[1] != (windowsRelayRetirementIdentity{}) && (intent.Old[1].File == 0 || intent.Old[1].Volume != lease.controlIdentity.Volume)) {
		return intent, nil, errWindowsRelayRetirement
	}
	return intent, raw, nil
}

func (lease *windowsRelayPayloadRetirement) publishIntent(ctx context.Context, intent windowsRelayRetirementIntent) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	staging := ".relay-retirement-" + hex.EncodeToString(nonce[:]) + ".tmp"
	handle, err := openWindowsRelayRetirementChild(lease.control, staging, false, windows.GENERIC_WRITE|windows.DELETE|windows.READ_CONTROL,
		windows.FILE_SHARE_READ, windows.FILE_CREATE, lease.access.journalSecurity)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(handle), staging)
	defer file.Close()
	published := false
	defer func() {
		if !published {
			remove := byte(1)
			_ = windows.NtSetInformationFile(handle, &windows.IO_STATUS_BLOCK{}, &remove, 1, windows.FileDispositionInformation)
		}
	}()
	if _, err := windowsRelayRetirementObject(handle, false); err != nil || !lease.access.journal(handle) {
		return fmt.Errorf("retirement journal staging object: %w", errors.Join(errWindowsRelayRetirement, err))
	}
	raw, err := json.Marshal(intent)
	if err != nil || len(raw) > windowsRelayRetirementLimit {
		return errWindowsRelayRetirement
	}
	if n, err := file.Write(raw); err != nil || n != len(raw) {
		return errors.Join(errWindowsRelayRetirement, err)
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := lease.check(ctx); err != nil {
		return err
	}
	if err := windowsRelayRetirementRename(handle, lease.control, lease.journal); err != nil {
		return fmt.Errorf("publish retirement intent name: %w", err)
	}
	published = true
	return windows.FlushFileBuffers(lease.control)
}

func (lease *windowsRelayPayloadRetirement) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease.control == 0 || lease.room == 0 || !windowsRelayRetirementFence(lease.root, lease.fence) {
		return errWindowsRelayRetirement
	}
	if err := lease.current(); err != nil {
		return err
	}
	return lease.checkRoom()
}

func (lease *windowsRelayPayloadRetirement) checkRoom() error {
	identity, err := windowsRelayRetirementObject(lease.room, true)
	if err != nil || identity != lease.scope.Room {
		return errors.Join(errWindowsRelayRetirement, err)
	}
	owner, parents, err := pinWindowsRelayRestoreOwner(lease.roomPath, lease.scope.Project, lease.access.room)
	if err != nil {
		return err
	}
	defer parents.close()
	defer owner.Close()
	if lease.scope.RestoreOperation != "" {
		marker, err := readWindowsRelayRetirementEvidence(lease.control, lease.scope.Volume+".relay-restore.json",
			windowsRelayRestoreMarkerLimit, lease.access.control)
		var info windows.ByHandleFileInformation
		if err != nil || windows.GetFileInformationByHandle(lease.room, &info) != nil ||
			!windowsRelayRestoreMarkerMatches(marker, lease.scope.Project, lease.scope.Volume, lease.scope.RestoreOperation, info) {
			return errors.Join(errWindowsRelayRetirement, err)
		}
	}
	return nil
}

func (lease *windowsRelayPayloadRetirement) checkSlot(slot windowsRelayRetirementSlot, expected windowsRelayRetirementIdentity) (bool, error) {
	var active, retired windowsRelayRetirementIdentity
	for _, item := range []struct {
		name   string
		output *windowsRelayRetirementIdentity
	}{{slot.old, &active}, {slot.retired, &retired}, {slot.next, nil}} {
		handle, identity, err := windowsRelayRetirementDirectory(slot.parent, item.name, 0)
		if err != nil {
			return false, err
		}
		if handle != 0 {
			windows.CloseHandle(handle)
		}
		if item.output != nil {
			*item.output = identity
		} else if identity.File != 0 {
			return false, errWindowsRelayRetirement
		}
	}
	if expected.File == 0 {
		if active.File != 0 || retired.File != 0 {
			return false, errWindowsRelayRetirement
		}
		return false, nil
	}
	if retired == expected && active.File == 0 {
		return false, nil
	}
	if active == expected && retired.File == 0 {
		return true, nil
	}
	return false, errWindowsRelayRetirement
}

// retire publishes one immutable recovery intent, then reconciles two
// non-replacing NTFS renames. No part of this operation grants a generation.
func (lease *windowsRelayPayloadRetirement) retire(ctx context.Context) (string, error) {
	if err := lease.check(ctx); err != nil {
		return "", err
	}
	intent, _, err := lease.readIntent()
	if errors.Is(err, os.ErrNotExist) {
		intent = windowsRelayRetirementIntent{Version: 1, Scope: lease.scope, Control: lease.controlIdentity, Fence: lease.fenceIdentity}
		for i, slot := range lease.slots {
			handle, identity, err := windowsRelayRetirementDirectory(slot.parent, slot.old, 0)
			if err != nil {
				return "", err
			}
			if handle != 0 {
				windows.CloseHandle(handle)
			}
			intent.Old[i] = identity
			if active, err := lease.checkSlot(slot, identity); err != nil || active != (identity.File != 0) {
				return "", errors.Join(errWindowsRelayRetirement, err)
			}
		}
		if err := lease.publishIntent(ctx, intent); err != nil {
			return "", fmt.Errorf("publish retirement intent: %w", err)
		}
	} else if err != nil {
		return "", err
	}
	// Check both slots before changing either. An already-observed retirement
	// is accepted only when the immutable intent names the exact NTFS object.
	var pending [2]bool
	for i, slot := range lease.slots {
		pending[i], err = lease.checkSlot(slot, intent.Old[i])
		if err != nil {
			return "", err
		}
	}
	// On retry, a prior process may have failed after publishing the intent
	// name or a rename. Flush before proceeding to the next namespace.
	if err := windows.FlushFileBuffers(lease.control); err != nil {
		return "", err
	}
	for i, slot := range lease.slots {
		if pending[i] {
			if err := lease.check(ctx); err != nil {
				return "", err
			}
			handle, identity, err := windowsRelayRetirementDirectory(slot.parent, slot.old, windows.DELETE)
			if err != nil || identity != intent.Old[i] {
				if handle != 0 {
					windows.CloseHandle(handle)
				}
				return "", errors.Join(errWindowsRelayRetirement, err)
			}
			err = windowsRelayRetirementRename(handle, slot.parent, slot.retired)
			if err := errors.Join(err, windows.CloseHandle(handle)); err != nil {
				return "", fmt.Errorf("retire Relay namespace %d: %w", i+1, err)
			}
		}
		if err := windows.FlushFileBuffers(slot.parent); err != nil {
			return "", err
		}
	}
	return lease.verify(ctx)
}

// verify never publishes a journal or repeats a rename. Use it at both host
// authority barriers. The receipt is bound to the exact durable intent.
func (lease *windowsRelayPayloadRetirement) verify(ctx context.Context) (string, error) {
	if err := lease.check(ctx); err != nil {
		return "", err
	}
	intent, raw, err := lease.readIntent()
	if err != nil {
		return "", err
	}
	for i, slot := range lease.slots {
		if pending, err := lease.checkSlot(slot, intent.Old[i]); err != nil || pending {
			return "", errors.Join(errWindowsRelayRetirement, err)
		}
		if err := windows.FlushFileBuffers(slot.parent); err != nil {
			return "", err
		}
	}
	if err := lease.check(ctx); err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}
