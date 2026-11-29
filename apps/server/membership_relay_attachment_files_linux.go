package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"pawtalk/server/internal/relaypolicy"
)

var errRelayAttachmentCiphertext = errors.New("relay attachment ciphertext does not match its reservation")

// These are filesystem effects for an already authorized immutable ledger
// reservation. The caller supplies the server-assigned ID and admitted size
// and keeps the exact reservation fenced for the duration of the effect.
// The filesystem provides neither authorization nor quota reservation.
type relayAttachmentReservation struct {
	scope  relaypolicy.FriendCodeScope
	id     [32]byte
	size   int64
	digest [sha256.Size]byte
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

func verifyRelayAttachment(ctx context.Context, file *os.File, reservation relayAttachmentReservation) error {
	return checkRelayAttachmentBytes(ctx, reservation, file, io.Discard)
}

func checkRelayAttachmentBytes(ctx context.Context, reservation relayAttachmentReservation, source io.Reader, target io.Writer) error {
	digest := sha256.New()
	scratch := make([]byte, 32*1024)
	reader := relayAttachmentReader{ctx: ctx, source: source}
	read, err := io.CopyBuffer(io.MultiWriter(target, digest), io.LimitReader(reader, reservation.size), scratch)
	if err != nil {
		return err
	}
	var extra [1]byte
	n, err := io.ReadFull(reader, extra[:])
	if n == 0 && err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if read != reservation.size || n != 0 || [sha256.Size]byte(digest.Sum(nil)) != reservation.digest {
		return errRelayAttachmentCiphertext
	}
	return ctx.Err()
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

type relayAttachmentReader struct {
	ctx    context.Context
	source io.Reader
}

func (reader relayAttachmentReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.source.Read(buffer)
}
