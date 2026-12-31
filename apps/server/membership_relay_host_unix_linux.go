package main

import (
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
	body, err := json.Marshal(struct {
		Operation string `json:"operation"`
		Request   any    `json:"request"`
	}{operation, request})
	if err != nil {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	reply, err := transport.exchangeFrame(ctx, body)
	if err != nil {
		return relayHostObservationResponse{}, err
	}
	return decodeRelayHostReply(reply)
}

// The deny-policy bridge returns a versioned response rather than the legacy
// mac-only object. It shares the same authenticated, one-frame Host transport.
func (transport relayHostUnixTransport) exchangeDenyPolicy(ctx context.Context, wire []byte) ([]byte, error) {
	return transport.exchangeFrame(ctx, wire)
}

// The Community disclosure client builds and verifies its own schema 2/3
// envelope. Reuse the pinned, bounded one-frame Host connection.
func (transport relayHostUnixTransport) exchangeCommunityDisclosureHost(ctx context.Context, wire []byte) ([]byte, error) {
	return transport.exchangeFrame(ctx, wire)
}

func (transport relayHostUnixTransport) exchangeRelayV2BrokerStatus(ctx context.Context, wire []byte) ([]byte, error) {
	return transport.exchangeFrame(ctx, wire)
}

func (transport relayHostUnixTransport) exchangeFrame(ctx context.Context, body []byte) ([]byte, error) {
	if !filepath.IsAbs(transport.path) || !transport.validPeerPolicy() || len(body) == 0 || len(body) > relayHostUnixFrameLimit {
		return nil, errRelayHostObservationDenied
	}

	callCtx, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	connection, err := transport.open(callCtx)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	defer connection.Close()
	stop := context.AfterFunc(callCtx, func() { _ = connection.SetDeadline(time.Now()) })
	defer stop()

	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), uint32(len(body)))
	frame = append(frame, body...)
	if written, err := connection.Write(frame); err != nil || written != len(frame) || connection.CloseWrite() != nil {
		return nil, errRelayHostObservationDenied
	}
	var size [4]byte
	if _, err := io.ReadFull(connection, size[:]); err != nil {
		return nil, errRelayHostObservationDenied
	}
	length := binary.BigEndian.Uint32(size[:])
	if length == 0 || length > relayHostUnixFrameLimit {
		return nil, errRelayHostObservationDenied
	}
	reply := make([]byte, length)
	if _, err := io.ReadFull(connection, reply); err != nil {
		return nil, errRelayHostObservationDenied
	}
	// One response per connection. A valid proof followed by another frame or
	// more bytes is a protocol error.
	if _, err := io.ReadFull(connection, size[:1]); err != io.EOF || callCtx.Err() != nil {
		return nil, errRelayHostObservationDenied
	}
	return reply, nil
}

func (transport relayHostUnixTransport) open(ctx context.Context) (*net.UnixConn, error) {
	deadline, bounded := ctx.Deadline()
	if !bounded || !filepath.IsAbs(transport.path) || !transport.validPeerPolicy() {
		return nil, errRelayHostObservationDenied
	}
	stream, err := (&net.Dialer{}).DialContext(ctx, "unix", transport.path)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	connection := stream.(*net.UnixConn)
	if connection.SetDeadline(deadline) != nil || !transport.matchesPeer(connection) || ctx.Err() != nil {
		_ = connection.Close()
		return nil, errRelayHostObservationDenied
	}
	return connection, nil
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
	if controlErr != nil || err != nil || credentials == nil {
		return false
	}
	if transport.composeHost {
		// A Host peer outside the container PID namespace can appear as PID 0,
		// while a same-namespace root helper has its real positive PID. The
		// read-only, Host-owned mount and per-runtime secret bind the endpoint;
		// the Manager independently pins the exact Server peer and pidfd.
		return credentials.Uid == 0 && credentials.Gid == 0
	}
	return transport.peer == (relayHostUnixPeer{pid: credentials.Pid, uid: credentials.Uid, gid: credentials.Gid})
}
