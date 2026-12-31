package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestFramedRelaySnapshotReaderRejectsTruncationAndOversize(t *testing.T) {
	frame := func(size uint32, payload []byte) []byte {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], size)
		return append(header[:], payload...)
	}
	for _, data := range [][]byte{
		frame(5, []byte("abc")),
		frame(embeddedRelaySnapshotChunk+1, nil),
		[]byte{0, 0},
	} {
		reader := &framedRelaySnapshotReader{source: bytes.NewReader(data)}
		_, err := io.ReadAll(reader)
		if !errors.Is(err, errRelayAggregateCheckpointInvalid) {
			t.Fatalf("accepted malformed snapshot frame %x: %v", data, err)
		}
	}
	valid := append(frame(3, []byte("abc")), frame(0, nil)...)
	reader := &framedRelaySnapshotReader{source: bytes.NewReader(valid)}
	if got, err := io.ReadAll(reader); err != nil || string(got) != "abc" || !reader.done {
		t.Fatalf("valid framed stream = %q, %v, done=%t", got, err, reader.done)
	}
}
