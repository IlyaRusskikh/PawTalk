package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"pawtalk/server/internal/relaypolicy"
)

func (lease *relayPayloadLease) matchesAttachmentScope(scope relaypolicy.FriendCodeScope) bool {
	name, err := relayPayloadScopeName(scope)
	if lease == nil || err != nil {
		return false
	}
	lease.mu.RLock()
	defer lease.mu.RUnlock()
	return lease.liveScope == name && lease.attachments != nil
}

func (lease *relayPayloadLease) scanRelayAttachmentCheckpoint(ctx context.Context, scope relaypolicy.FriendCodeScope,
	visit func(string) error) error {
	lease.mu.RLock()
	defer lease.mu.RUnlock()
	name, err := relayPayloadScopeName(scope)
	if err != nil || lease.liveScope != name || lease.attachments == nil {
		return errRelayPayloadUnavailable
	}
	fd, err := unix.Openat(int(lease.attachments.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(fd), "relay-attachments")
	defer directory.Close()
	return scanRelayAttachmentCheckpointNames(ctx, directory, visit)
}

// A successful write has a verified final entry and no staging entry after
// directory sync. After an error the ledger must keep its reservation;
// retrying the same value can finish a publish whose outcome was ambiguous.
// source must honor the caller's cancellation or I/O deadline.
func (lease *relayPayloadLease) writeRelayAttachment(ctx context.Context, reservation relayAttachmentReservation, source io.Reader) error {
	if source == nil {
		return errRelayPayloadUnavailable
	}
	return lease.withRelayAttachment(ctx, reservation, func(directory *os.File, name string) error {
		fd := int(directory.Fd())
		staging := "part-" + name
		existing, err := openRelayAttachmentFile(fd, name)
		if err == nil {
			err = verifyRelayAttachment(ctx, existing, reservation)
			if err := errors.Join(err, existing.Close()); err != nil {
				return err
			}
		} else {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := removeRelayAttachmentFile(fd, staging); err != nil {
				return err
			}
			if err := writeRelayAttachmentStage(ctx, fd, staging, reservation, source); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			// Linkat publishes complete bytes atomically without replacing
			// any existing name. Both entries are in the same directory.
			if err := unix.Linkat(fd, staging, fd, name, 0); err != nil {
				return err
			}
		}
		if err := removeRelayAttachmentFile(fd, staging); err != nil {
			return err
		}
		return directory.Sync()
	})
}

// A successful chunk is durable in the pinned staging directory. Only then
// may the caller advance the ledger's committed prefix.
func (lease *relayPayloadLease) writeRelayAttachmentChunk(ctx context.Context, reservation relayAttachmentReservation,
	offset, length int64, source io.Reader) error {
	if !validRelayAttachmentChunk(reservation, offset, length, source) {
		return errRelayAttachmentCiphertext
	}
	return lease.withRelayAttachment(ctx, reservation, func(directory *os.File, name string) error {
		fd := int(directory.Fd())
		var status unix.Stat_t
		err := unix.Fstatat(fd, name, &status, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return errRelayPayloadUnavailable
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		flags := unix.O_RDWR
		if offset == 0 {
			flags |= unix.O_CREAT
		}
		stage, err := openRelayAttachmentStage(fd, "part-"+name, flags)
		if err != nil {
			return err
		}
		if err := errors.Join(appendRelayAttachmentChunk(ctx, stage, offset, length, source), stage.Close()); err != nil {
			return err
		}
		return directory.Sync()
	})
}

// The caller has committed the full prefix. Only a verified object may be
// linked under the final name, and an interrupted publication is retryable.
func (lease *relayPayloadLease) publishRelayAttachmentStage(ctx context.Context, reservation relayAttachmentReservation) error {
	return lease.withRelayAttachment(ctx, reservation, func(directory *os.File, name string) error {
		fd := int(directory.Fd())
		staging := "part-" + name
		file, err := openRelayAttachmentFile(fd, name)
		if errors.Is(err, os.ErrNotExist) {
			stage, err := openRelayAttachmentStage(fd, staging, unix.O_RDONLY)
			if err != nil {
				return err
			}
			if err := errors.Join(verifyRelayAttachment(ctx, stage, reservation), stage.Close()); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := unix.Linkat(fd, staging, fd, name, 0); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if err := errors.Join(verifyRelayAttachment(ctx, file, reservation), file.Close()); err != nil {
			return err
		}
		// Keep the stage until the new name is durable, including on a replay
		// that finds a link from an earlier attempt.
		if err := directory.Sync(); err != nil {
			return err
		}
		if err := removeRelayAttachmentFile(fd, staging); err != nil {
			return err
		}
		return directory.Sync()
	})
}

// consume is synchronous and may use the verified descriptor only during the
// callback. A future transfer must enforce its own authorization and deadlines.
func (lease *relayPayloadLease) readRelayAttachment(ctx context.Context, reservation relayAttachmentReservation, consume func(io.Reader) error) error {
	if consume == nil {
		return errRelayPayloadUnavailable
	}
	return lease.withRelayAttachment(ctx, reservation, func(directory *os.File, name string) error {
		file, err := openRelayAttachmentFile(int(directory.Fd()), name)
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

// The reservation can be released only after this succeeds and the ledger
// independently excludes new writes and outstanding references.
func (lease *relayPayloadLease) removeRelayAttachment(ctx context.Context, reservation relayAttachmentReservation) error {
	return lease.withRelayAttachment(ctx, reservation, func(directory *os.File, name string) error {
		fd := int(directory.Fd())
		final, err := openRelayAttachmentFile(fd, name)
		if err == nil {
			err = verifyRelayAttachment(ctx, final, reservation)
			if err := errors.Join(err, final.Close()); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, entry := range []string{"part-" + name, name} {
			if err := removeRelayAttachmentFile(fd, entry); err != nil {
				return err
			}
		}
		return directory.Sync()
	})
}

func (lease *relayPayloadLease) withRelayAttachment(ctx context.Context, reservation relayAttachmentReservation,
	effect func(directory *os.File, name string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Keep the generation alive during I/O. Bound synchronization state
	// while unrelated server-assigned IDs normally use different slots.
	// A caller must cancel and join transfers before closing the lease.
	lease.mu.RLock()
	defer lease.mu.RUnlock()
	scope, err := relayPayloadScopeName(reservation.scope)
	if err != nil || scope != lease.liveScope || lease.attachments == nil ||
		reservation.id == ([32]byte{}) || reservation.size < 1 {
		return errRelayPayloadUnavailable
	}
	slot := &lease.attachmentEffects[int(reservation.id[0])%len(lease.attachmentEffects)]
	slot.Lock()
	defer slot.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return effect(lease.attachments, hex.EncodeToString(reservation.id[:]))
}

func openRelayAttachmentFile(directory int, name string) (*os.File, error) {
	fd, err := unix.Openat(directory, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		file.Close()
		return nil, errors.Join(errRelayPayloadUnavailable, err)
	}
	return file, nil
}

func openRelayAttachmentStage(directory int, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(directory, name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	var status unix.Stat_t
	err = unix.Fstat(fd, &status)
	if err != nil || status.Mode&unix.S_IFMT != unix.S_IFREG || status.Mode&0077 != 0 || status.Nlink != 1 {
		return nil, errors.Join(errRelayPayloadUnavailable, err, file.Close())
	}
	return file, nil
}

func writeRelayAttachmentStage(ctx context.Context, directory int, staging string, reservation relayAttachmentReservation, source io.Reader) error {
	fd, err := unix.Openat(directory, staging, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), staging)
	err = checkRelayAttachmentBytes(ctx, reservation, source, file)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func removeRelayAttachmentFile(directory int, name string) error {
	var status unix.Stat_t
	err := unix.Fstatat(directory, name, &status, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if status.Mode&unix.S_IFMT != unix.S_IFREG || status.Mode&0077 != 0 {
		return errRelayPayloadUnavailable
	}
	return unix.Unlinkat(directory, name, 0)
}
