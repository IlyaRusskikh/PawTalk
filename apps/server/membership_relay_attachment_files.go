package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"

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

func verifyRelayAttachment(ctx context.Context, file *os.File, reservation relayAttachmentReservation) error {
	return checkRelayAttachmentBytes(ctx, reservation, file, io.Discard)
}

func checkRelayAttachmentBytes(ctx context.Context, reservation relayAttachmentReservation, source io.Reader, target io.Writer) error {
	digest := sha256.New()
	if err := copyExactRelayAttachmentBytes(ctx, reservation.size, source, io.MultiWriter(target, digest)); err != nil {
		return err
	}
	if [sha256.Size]byte(digest.Sum(nil)) != reservation.digest {
		return errRelayAttachmentCiphertext
	}
	return ctx.Err()
}

func copyExactRelayAttachmentBytes(ctx context.Context, length int64, source io.Reader, target io.Writer) error {
	scratch := make([]byte, 32*1024)
	reader := relayAttachmentReader{ctx: ctx, source: source}
	read, err := io.CopyBuffer(target, io.LimitReader(reader, length), scratch)
	if err != nil {
		return err
	}
	var extra [1]byte
	n, err := io.ReadFull(reader, extra[:])
	if n == 0 && err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if read != length || n != 0 {
		return errRelayAttachmentCiphertext
	}
	return ctx.Err()
}

func validRelayAttachmentChunk(reservation relayAttachmentReservation, offset, length int64, source io.Reader) bool {
	return source != nil && offset >= 0 && offset < reservation.size && length > 0 && length <= reservation.size-offset
}

// The ledger owns offset. Extra bytes can be left by an earlier write whose
// commit was interrupted. A smaller file cannot be repaired by inventing bytes
// for the already committed prefix.
func appendRelayAttachmentChunk(ctx context.Context, stage *os.File, offset, length int64, source io.Reader) error {
	info, err := stage.Stat()
	if err != nil {
		return err
	}
	if info.Size() < offset {
		return errRelayAttachmentCiphertext
	}
	if info.Size() > offset {
		if err := stage.Truncate(offset); err != nil {
			return err
		}
	}
	if _, err := stage.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	if err := copyExactRelayAttachmentBytes(ctx, length, source, stage); err != nil {
		return err
	}
	return stage.Sync()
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
