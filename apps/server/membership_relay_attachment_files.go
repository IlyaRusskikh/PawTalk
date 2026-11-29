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
