package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

var errWindowsRelayAttachmentUnavailable = errors.New("relay attachment storage is unsafe or unavailable")

// The trusted generation owner must supply an exclusive, ACL-protected local
// directory handle opened for read/write without FILE_SHARE_DELETE. This type
// owns the duplicate and never reopens the directory by path.
type windowsRelayAttachmentLease struct {
	mu        sync.RWMutex
	scope     relaypolicy.FriendCodeScope
	directory windows.Handle
	effects   [64]sync.Mutex
}

func (lease *windowsRelayAttachmentLease) matchesAttachmentScope(scope relaypolicy.FriendCodeScope) bool {
	if lease == nil {
		return false
	}
	lease.mu.RLock()
	defer lease.mu.RUnlock()
	return lease.directory != 0 && lease.scope == scope
}

func (lease *windowsRelayAttachmentLease) scanRelayAttachmentCheckpoint(ctx context.Context, scope relaypolicy.FriendCodeScope,
	visit func(string) error) error {
	// Directory enumeration restarts on the duplicated file object, whose
	// position is shared with the original. Serialize all enumerations.
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.directory == 0 || lease.scope != scope {
		return errWindowsRelayAttachmentUnavailable
	}
	var owned windows.Handle
	process := windows.CurrentProcess()
	if err := windows.DuplicateHandle(process, lease.directory, process, &owned, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return err
	}
	directory := os.NewFile(uintptr(owned), "relay-attachments")
	defer directory.Close()
	return scanRelayAttachmentCheckpointNames(ctx, directory, visit)
}

func openWindowsRelayAttachmentLease(scope relaypolicy.FriendCodeScope, directory windows.Handle) (*windowsRelayAttachmentLease, error) {
	if directory == 0 || directory == windows.InvalidHandle ||
		!validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) {
		return nil, errWindowsRelayAttachmentUnavailable
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(directory, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, errWindowsRelayAttachmentUnavailable
	}
	var filesystem [16]uint16
	if err := windows.GetVolumeInformationByHandle(directory, nil, 0, nil, nil, nil, &filesystem[0], uint32(len(filesystem))); err != nil {
		return nil, err
	}
	if windows.UTF16ToString(filesystem[:]) != "NTFS" {
		return nil, errWindowsRelayAttachmentUnavailable
	}
	if err := windows.FlushFileBuffers(directory); err != nil {
		return nil, err
	}
	var owned windows.Handle
	process := windows.CurrentProcess()
	if err := windows.DuplicateHandle(process, directory, process, &owned, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	return &windowsRelayAttachmentLease{scope: scope, directory: owned}, nil
}

// The owner cancels and joins transfers before retiring the generation.
func (lease *windowsRelayAttachmentLease) close() error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.directory == 0 {
		return nil
	}
	err := windows.CloseHandle(lease.directory)
	lease.directory = 0
	return err
}

func (lease *windowsRelayAttachmentLease) withRelayAttachment(ctx context.Context, reservation relayAttachmentReservation,
	effect func(windows.Handle, string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lease.mu.RLock()
	defer lease.mu.RUnlock()
	if lease.directory == 0 || lease.scope != reservation.scope || reservation.id == ([32]byte{}) || reservation.size < 1 {
		return errWindowsRelayAttachmentUnavailable
	}
	slot := &lease.effects[int(reservation.id[0])%len(lease.effects)]
	slot.Lock()
	defer slot.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return effect(lease.directory, hex.EncodeToString(reservation.id[:]))
}

// The caller bounds source.Read independently and keeps the reservation
// charged after any error, including a failed flush after the rename.
func (lease *windowsRelayAttachmentLease) writeRelayAttachment(ctx context.Context, reservation relayAttachmentReservation, source io.Reader) error {
	if source == nil {
		return errWindowsRelayAttachmentUnavailable
	}
	return lease.withRelayAttachment(ctx, reservation, func(directory windows.Handle, name string) error {
		staging := "part-" + name
		existing, err := openWindowsRelayAttachmentFile(directory, name, windows.GENERIC_READ, windows.FILE_OPEN)
		if err == nil {
			if err := errors.Join(verifyRelayAttachment(ctx, existing, reservation), existing.Close()); err != nil {
				return err
			}
		} else {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := removeWindowsRelayAttachmentFile(directory, staging); err != nil {
				return err
			}
			if err := publishWindowsRelayAttachment(ctx, directory, staging, name, reservation, source); err != nil {
				return err
			}
		}
		if err := removeWindowsRelayAttachmentFile(directory, staging); err != nil {
			return err
		}
		return windows.FlushFileBuffers(directory)
	})
}

// A successful chunk is durable in the pinned staging directory. Only then
// may the caller advance the ledger's committed prefix.
func (lease *windowsRelayAttachmentLease) writeRelayAttachmentChunk(ctx context.Context, reservation relayAttachmentReservation,
	offset, length int64, source io.Reader) error {
	if !validRelayAttachmentChunk(reservation, offset, length, source) {
		return errRelayAttachmentCiphertext
	}
	return lease.withRelayAttachment(ctx, reservation, func(directory windows.Handle, name string) error {
		if err := requireWindowsRelayAttachmentAbsent(directory, name); err != nil {
			return err
		}
		disposition := uint32(windows.FILE_OPEN)
		if offset == 0 {
			disposition = windows.FILE_OPEN_IF
		}
		stage, err := openWindowsRelayAttachmentFile(directory, "part-"+name, windows.GENERIC_WRITE, disposition)
		if err != nil {
			return err
		}
		if err := errors.Join(appendRelayAttachmentChunk(ctx, stage, offset, length, source), stage.Close()); err != nil {
			return err
		}
		return windows.FlushFileBuffers(directory)
	})
}

// The caller has committed the full prefix. Only a verified object may be
// renamed under the final name, and an interrupted publication is retryable.
func (lease *windowsRelayAttachmentLease) publishRelayAttachmentStage(ctx context.Context, reservation relayAttachmentReservation) error {
	return lease.withRelayAttachment(ctx, reservation, func(directory windows.Handle, name string) error {
		staging := "part-" + name
		file, err := openWindowsRelayAttachmentFile(directory, name, windows.GENERIC_READ, windows.FILE_OPEN)
		if errors.Is(err, os.ErrNotExist) {
			stage, err := openWindowsRelayAttachmentFile(directory, staging, windows.GENERIC_READ|windows.DELETE, windows.FILE_OPEN)
			if err != nil {
				return err
			}
			err = verifyRelayAttachment(ctx, stage, reservation)
			if err == nil {
				err = renameWindowsRelayAttachment(ctx, directory, name, stage)
			}
			if err := errors.Join(err, stage.Close()); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if err := errors.Join(verifyRelayAttachment(ctx, file, reservation), file.Close()); err != nil {
			return err
		}
		if err := removeWindowsRelayAttachmentFile(directory, staging); err != nil {
			return err
		}
		return windows.FlushFileBuffers(directory)
	})
}

func (lease *windowsRelayAttachmentLease) readRelayAttachment(ctx context.Context, reservation relayAttachmentReservation, consume func(io.Reader) error) error {
	if consume == nil {
		return errWindowsRelayAttachmentUnavailable
	}
	return lease.withRelayAttachment(ctx, reservation, func(directory windows.Handle, name string) error {
		file, err := openWindowsRelayAttachmentFile(directory, name, windows.GENERIC_READ, windows.FILE_OPEN)
		if err != nil {
			return err
		}
		defer file.Close()
		if err := verifyRelayAttachment(ctx, file, reservation); err != nil {
			return err
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return consume(io.LimitReader(relayAttachmentReader{ctx: ctx, source: file}, reservation.size))
	})
}

func (lease *windowsRelayAttachmentLease) removeRelayAttachment(ctx context.Context, reservation relayAttachmentReservation) error {
	return lease.withRelayAttachment(ctx, reservation, func(directory windows.Handle, name string) error {
		file, err := openWindowsRelayAttachmentFile(directory, name, windows.GENERIC_READ|windows.DELETE, windows.FILE_OPEN)
		if err == nil {
			err = verifyRelayAttachment(ctx, file, reservation)
			if err == nil {
				err = markWindowsRelayAttachmentDeleted(file)
			}
			if err := errors.Join(err, file.Close()); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := removeWindowsRelayAttachmentFile(directory, "part-"+name); err != nil {
			return err
		}
		if err := windows.FlushFileBuffers(directory); err != nil {
			return err
		}
		return requireWindowsRelayAttachmentAbsent(directory, name)
	})
}

func openWindowsRelayAttachmentFile(directory windows.Handle, name string, access, disposition uint32) (*os.File, error) {
	leaf, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{RootDirectory: directory, ObjectName: leaf, Attributes: windows.OBJ_DONT_REPARSE}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, access|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, &attrs,
		&windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ, disposition,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_WRITE_THROUGH,
		0, 0)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(handle, &info)
	if err != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		windows.CloseHandle(handle)
		return nil, errors.Join(errWindowsRelayAttachmentUnavailable, err)
	}
	return os.NewFile(uintptr(handle), name), nil
}

func publishWindowsRelayAttachment(ctx context.Context, directory windows.Handle, staging, name string,
	reservation relayAttachmentReservation, source io.Reader) (err error) {
	file, err := openWindowsRelayAttachmentFile(directory, staging, windows.GENERIC_WRITE|windows.DELETE, windows.FILE_CREATE)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if err := checkRelayAttachmentBytes(ctx, reservation, source, file); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return renameWindowsRelayAttachment(ctx, directory, name, file)
}

func renameWindowsRelayAttachment(ctx context.Context, directory windows.Handle, name string, file *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// FILE_RENAME_INFORMATION, with ReplaceIfExists clear. The target name
	// is the generated 64-character ASCII hex ID and is directory-relative.
	var target struct {
		replace        byte
		root           windows.Handle
		fileNameLength uint32
		fileName       [64]uint16
	}
	target.root = directory
	target.fileNameLength = uint32(len(name) * 2)
	for i, digit := range name {
		target.fileName[i] = uint16(digit)
	}
	return windows.NtSetInformationFile(windows.Handle(file.Fd()), &windows.IO_STATUS_BLOCK{},
		(*byte)(unsafe.Pointer(&target)), uint32(unsafe.Sizeof(target)), windows.FileRenameInformation)
}

func markWindowsRelayAttachmentDeleted(file *os.File) error {
	remove := byte(1)
	return windows.NtSetInformationFile(windows.Handle(file.Fd()), &windows.IO_STATUS_BLOCK{},
		&remove, uint32(unsafe.Sizeof(remove)), windows.FileDispositionInformation)
}

func removeWindowsRelayAttachmentFile(directory windows.Handle, name string) error {
	file, err := openWindowsRelayAttachmentFile(directory, name, windows.DELETE, windows.FILE_OPEN)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := errors.Join(markWindowsRelayAttachmentDeleted(file), file.Close()); err != nil {
		return err
	}
	return requireWindowsRelayAttachmentAbsent(directory, name)
}

func requireWindowsRelayAttachmentAbsent(directory windows.Handle, name string) error {
	file, err := openWindowsRelayAttachmentFile(directory, name, windows.GENERIC_READ, windows.FILE_OPEN)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.Join(errWindowsRelayAttachmentUnavailable, file.Close())
}
