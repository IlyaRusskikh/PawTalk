package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	relayWindowsPipePrefix = `\\.\pipe\PawTalk.Relay.Host.`
	relayWindowsFrameLimit = 4096
	relayWindowsPipeRetry  = 10 * time.Millisecond
)

type relayWindowsHostTransport struct {
	name    string
	host    windows.Handle
	service windows.Handle
	pid     uint32
	owner   *windows.SID
}

// The launch-time capability is supplied by a qualified local service. The
// handle and session secret cannot come from the environment or Server data.
// Ordinary Windows startup keeps using the unqualified provider and denies.
func verifyPinnedWindowsRelayStartup(ctx context.Context, store *membershipStore, binding relayHostBinding,
	operation, pipe string, manager windows.Handle, secret [32]byte) error {
	if secret == ([32]byte{}) {
		return errRelayHostObservationDenied
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return errRelayHostObservationDenied
	}
	transport, err := relayWindowsTransportForProcess(pipe, manager, system)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(transport.host)
	return verifyOrInitializeRelayStartup(ctx, store, binding, operation, secret, time.Now, transport.observe, transport.genesis)
}

func relayWindowsTransportForProcess(pipe string, process windows.Handle, owner *windows.SID) (relayWindowsHostTransport, error) {
	denied := relayWindowsHostTransport{}
	if !strings.HasPrefix(pipe, relayWindowsPipePrefix) ||
		!validHexID(strings.TrimPrefix(pipe, relayWindowsPipePrefix), 32) || owner == nil || !owner.IsValid() {
		return denied, errRelayHostObservationDenied
	}
	current := windows.CurrentProcess()
	var pinned windows.Handle
	if err := windows.DuplicateHandle(current, process, current, &pinned,
		windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, 0); err != nil {
		return denied, errRelayHostObservationDenied
	}
	transport := relayWindowsHostTransport{name: pipe, host: pinned, owner: owner}
	pid, err := windows.GetProcessId(pinned)
	if err != nil || pid <= 1 || !transport.alive() {
		windows.CloseHandle(pinned)
		return denied, errRelayHostObservationDenied
	}
	transport.pid = pid
	return transport, nil
}

// Ordinary LocalService cannot inspect the LocalSystem Manager process DACL.
// SCM identifies the installed service and its live PID; the pipe peer must be
// that PID and retain the exact SYSTEM-owned ACL throughout each exchange.
func relayWindowsTransportForService(pipe string, service windows.Handle, pid uint32, owner *windows.SID) (relayWindowsHostTransport, error) {
	denied := relayWindowsHostTransport{}
	if !strings.HasPrefix(pipe, relayWindowsPipePrefix) ||
		!validHexID(strings.TrimPrefix(pipe, relayWindowsPipePrefix), 32) ||
		owner == nil || !owner.IsValid() || service == 0 || pid <= 1 {
		return denied, errRelayHostObservationDenied
	}
	transport := relayWindowsHostTransport{name: pipe, service: service, pid: pid, owner: owner}
	if !transport.alive() {
		return denied, errRelayHostObservationDenied
	}
	return transport, nil
}

func (transport relayWindowsHostTransport) observe(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "observe", request)
}

func (transport relayWindowsHostTransport) genesis(ctx context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "genesis", request)
}

func (transport relayWindowsHostTransport) transition(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "transition", request)
}

func (transport relayWindowsHostTransport) reset(ctx context.Context, request relayHostResetRequest) (relayHostObservationResponse, error) {
	return transport.exchange(ctx, "reset", request)
}

func (transport relayWindowsHostTransport) alive() bool {
	if transport.service != 0 {
		status, err := (&mgr.Service{Handle: transport.service}).Query()
		return err == nil && status.State == svc.Running && status.ProcessId == transport.pid
	}
	if transport.host == 0 {
		return false
	}
	state, err := windows.WaitForSingleObject(transport.host, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

func (transport relayWindowsHostTransport) matchesPeer(pipe windows.Handle) bool {
	var pid uint32
	if !transport.alive() || windows.GetNamedPipeServerProcessId(pipe, &pid) != nil || pid != transport.pid {
		return false
	}
	descriptor, err := windows.GetSecurityInfo(pipe, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	return err == nil && owner != nil && owner.Equals(transport.owner) && transport.alive()
}

func (transport relayWindowsHostTransport) connect(ctx context.Context) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(transport.name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	for ctx.Err() == nil && transport.alive() {
		pipe, err := windows.CreateFile(name, windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|
			windows.FILE_WRITE_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return pipe, err
		}
		// The previous client can close before the host has disconnected its
		// instance. Retry only the open, with no request bytes sent yet.
		select {
		case <-ctx.Done():
			return windows.InvalidHandle, ctx.Err()
		case <-time.After(relayWindowsPipeRetry):
		}
	}
	return windows.InvalidHandle, errRelayHostObservationDenied
}

func (transport relayWindowsHostTransport) exchange(ctx context.Context, operation string, request any) (relayHostObservationResponse, error) {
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

func (transport relayWindowsHostTransport) exchangeDenyPolicy(ctx context.Context, wire []byte) ([]byte, error) {
	return transport.exchangeFrame(ctx, wire)
}

// V38 uses the same pinned Manager process and bounded one-frame pipe. The
// separate authenticated Host runtime must still authorize the operation.
func (transport relayWindowsHostTransport) exchangeCommunityDisclosureHost(ctx context.Context, wire []byte) ([]byte, error) {
	return transport.exchangeFrame(ctx, wire)
}

func (transport relayWindowsHostTransport) exchangeRelayV2BrokerStatus(ctx context.Context, wire []byte) ([]byte, error) {
	return transport.exchangeFrame(ctx, wire)
}

func (transport relayWindowsHostTransport) exchangeFrame(ctx context.Context, body []byte) ([]byte, error) {
	if ctx.Err() != nil || !transport.alive() || len(body) == 0 || len(body) > relayWindowsFrameLimit {
		return nil, errRelayHostObservationDenied
	}
	call, cancel := context.WithTimeout(ctx, relayHostObservationMaxMillis*time.Millisecond)
	defer cancel()
	pipe, err := transport.connect(call)
	if err != nil {
		return nil, errRelayHostObservationDenied
	}
	stream := os.NewFile(uintptr(pipe), transport.name)
	defer stream.Close()
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if !transport.matchesPeer(pipe) || windows.SetNamedPipeHandleState(pipe, &mode, nil, nil) != nil {
		return nil, errRelayHostObservationDenied
	}
	deadline, _ := call.Deadline()
	if stream.SetDeadline(deadline) != nil || call.Err() != nil {
		return nil, errRelayHostObservationDenied
	}
	stop := context.AfterFunc(call, func() { _ = stream.SetDeadline(time.Now()) })
	defer stop()
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, len(body)+4), uint32(len(body)))
	frame = append(frame, body...)
	if n, err := stream.Write(frame); err != nil || n != len(frame) {
		return nil, errRelayHostObservationDenied
	}
	var reply [relayWindowsFrameLimit + 5]byte
	n, err := stream.Read(reply[:])
	if err != nil || n <= 4 || n > relayWindowsFrameLimit+4 || binary.BigEndian.Uint32(reply[:4]) != uint32(n-4) ||
		call.Err() != nil || !transport.matchesPeer(pipe) {
		return nil, errRelayHostObservationDenied
	}
	return reply[4:n], nil
}
