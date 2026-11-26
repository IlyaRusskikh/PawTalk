package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"syscall"
	"time"
)

const relayHostUnixFrameLimit = 4096

type relayHostUnixPeer struct {
	pid int32
	uid uint32
	gid uint32
}

// The launcher provides the trusted Manager process identity and socket path.
// This transport holds no runtime key. HMAC validation is performed separately
// by the authority query against the launcher's provisioned runtime secret.
type relayHostUnixTransport struct {
	path        string
	peer        relayHostUnixPeer
	composeHost bool
}

func (transport relayHostUnixTransport) observe(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "observe", request)
}

func (transport relayHostUnixTransport) genesis(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "genesis", request)
}

func (transport relayHostUnixTransport) reset(ctx context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "reset", request)
}

func (transport relayHostUnixTransport) transition(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "transition", request)
}

func (transport relayHostUnixTransport) exchange(ctx context.Context, operation string, request any) (relayHostObservationResponse, error) {
	denied := relayHostObservationResponse{}
	if !filepath.IsAbs(transport.path) || !transport.validPeerPolicy() {
		return denied, errRelayHostObservationDenied
	}
	body, err := json.Marshal(struct {
		Operation string `json:"operation"`
		Request   any    `json:"request"`
	}{operation, request})
	if err != nil || len(body) > relayHostUnixFrameLimit {
		return denied, errRelayHostObservationDenied
	}

	callCtx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	deadline, _ := callCtx.Deadline()
	stream, err := (&net.Dialer{}).DialContext(callCtx, "unix", transport.path)
	if err != nil {
		return denied, errRelayHostObservationDenied
	}
	connection := stream.(*net.UnixConn)
	defer connection.Close()
	if connection.SetDeadline(deadline) != nil ||
		!transport.matchesPeer(connection) || callCtx.Err() != nil {
		return denied, errRelayHostObservationDenied
	}
	stop := context.AfterFunc(callCtx, func() { _ = connection.SetDeadline(time.Now()) })
	defer stop()

	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), uint32(len(body)))
	frame = append(frame, body...)
	if written, err := connection.Write(frame); err != nil || written != len(frame) || connection.CloseWrite() != nil {
		return denied, errRelayHostObservationDenied
	}
	var size [4]byte
	if _, err := io.ReadFull(connection, size[:]); err != nil {
		return denied, errRelayHostObservationDenied
	}
	length := binary.BigEndian.Uint32(size[:])
	if length == 0 || length > relayHostUnixFrameLimit {
		return denied, errRelayHostObservationDenied
	}
	reply := make([]byte, length)
	if _, err := io.ReadFull(connection, reply); err != nil {
		return denied, errRelayHostObservationDenied
	}
	// One response per connection. A valid proof followed by another frame or
	// more bytes is a protocol error.
	if _, err := io.ReadFull(connection, size[:1]); err != io.EOF || callCtx.Err() != nil {
		return denied, errRelayHostObservationDenied
	}
	return decodeRelayHostUnixReply(reply)
}

func (transport relayHostUnixTransport) validPeerPolicy() bool {
	if transport.composeHost {
		return transport.peer == (relayHostUnixPeer{})
	}
	return transport.peer.pid > 0
}

func (transport relayHostUnixTransport) matchesPeer(connection *net.UnixConn) bool {
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	var credentials *syscall.Ucred
	controlErr := raw.Control(func(fd uintptr) {
		credentials, err = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	return controlErr == nil && err == nil && credentials != nil &&
		transport.peer == (relayHostUnixPeer{pid: credentials.Pid, uid: credentials.Uid, gid: credentials.Gid})
}

// Read exactly the single response field. Unmarshalling into a struct would
// silently accept duplicate fields and case-insensitive field spellings.
func decodeRelayHostUnixReply(reply []byte) (relayHostObservationResponse, error) {
	denied := relayHostObservationResponse{}
	decoder := json.NewDecoder(bytes.NewReader(reply))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return denied, errRelayHostObservationDenied
	}
	token, err = decoder.Token()
	if err != nil || token != "mac" {
		return denied, errRelayHostObservationDenied
	}
	var mac string
	if err := decoder.Decode(&mac); err != nil || !validHexID(mac, 64) {
		return denied, errRelayHostObservationDenied
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return denied, errRelayHostObservationDenied
	}
	if _, err := decoder.Token(); err != io.EOF {
		return denied, errRelayHostObservationDenied
	}
	return relayHostObservationResponse{MAC: mac}, nil
}
