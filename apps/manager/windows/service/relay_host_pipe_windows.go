package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsRelayPipePrefix = `\\.\pipe\PawTalk.Relay.Host.`
	windowsRelayFrameLimit = 4096
	windowsRelayCallLimit  = 5 * time.Second
)

var errWindowsRelayPeer = errors.New("Windows Relay host peer could not be verified")
var errWindowsRelayProcessIsolation = errors.New("Windows Relay Server process requires a protected LocalSystem-only access list")

// windowsRelayHostPipe handles transport only. Its caller owns the local
// recovery record and must authenticate and authorize each authority message.
type windowsRelayHostPipe struct {
	name        string
	pipe        windows.Handle
	process     windows.Handle
	pid         uint32
	root        string
	statusStage *atomic.Uint32
}

// The privileged service must supply the handle to the exact verified Server
// executable it launched. An SCM wrapper PID is not a Server process handle.
// The Server installation must have a service-specific SID in its token, and
// the launcher must isolate the process and initial thread DACLs at creation,
// before any untrusted process could duplicate a handle or control execution.
// Also validate the launch token's default DACL for subsequently created
// threads. serverProcess must allow the host to query its token and security.
func newWindowsRelayHostPipe(root string, serverProcess windows.Handle) (*windowsRelayHostPipe, error) {
	if !filepath.IsAbs(root) {
		return nil, errWindowsRelayPeer
	}
	root = filepath.Clean(root)
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, errWindowsRelayPeer
	}
	host, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !host.User.Sid.Equals(system) {
		return nil, errWindowsRelayPeer
	}
	localService, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		return nil, errWindowsRelayPeer
	}
	service, _, _, err := windows.LookupSID("", `NT SERVICE\`+serviceName("server", root))
	if err != nil || service.Equals(localService) {
		return nil, errWindowsRelayPeer
	}
	if err := verifyWindowsRelayServiceToken(serverProcess, localService, service, system); err != nil {
		return nil, err
	}
	processSecurity, err := windows.GetSecurityInfo(serverProcess, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || !windowsRelayProcessSecurityMatches(processSecurity, system) {
		return nil, errWindowsRelayProcessIsolation
	}
	// Use narrowly scoped client access. FILE_GENERIC_WRITE includes
	// FILE_CREATE_PIPE_INSTANCE, which the Server must not have.
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;GA;;;SY)(A;;0x00120183;;;" + service.String() + ")")
	if err != nil {
		return nil, err
	}
	endpoint, err := bindWindowsRelayHostPipe(serverProcess, descriptor)
	if err != nil {
		return nil, err
	}
	endpoint.root = root
	return endpoint, nil
}

func windowsRelayProcessSecurityMatches(descriptor *windows.SECURITY_DESCRIPTOR, system *windows.SID) bool {
	if descriptor == nil || system == nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(system) {
		return false
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	return windows.GetAce(acl, 0, &ace) == nil && ace != nil &&
		ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE &&
		(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(system)
}

func verifyWindowsRelayServiceToken(process windows.Handle, account, service, system *windows.SID) error {
	var token windows.Token
	if windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token) != nil {
		return errWindowsRelayPeer
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.Equals(account) || !windowsRelayTokenHasServiceSID(token, service) {
		return errWindowsRelayPeer
	}
	return verifyWindowsRelayThreadDefaults(token, service, system)
}

func windowsRelayTokenHasServiceSID(token windows.Token, service *windows.SID) bool {
	if !isWindowsRelayServiceSID(service) {
		return false
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return false
	}
	for _, group := range groups.AllGroups() {
		if group.Sid.Equals(service) &&
			group.Attributes&(windows.SE_GROUP_ENABLED|windows.SE_GROUP_USE_FOR_DENY_ONLY) == windows.SE_GROUP_ENABLED {
			return true
		}
	}
	return false
}

func bindWindowsRelayHostPipe(serverProcess windows.Handle, descriptor *windows.SECURITY_DESCRIPTOR) (*windowsRelayHostPipe, error) {
	if descriptor == nil {
		return nil, errWindowsRelayPeer
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	var pinned windows.Handle
	current := windows.CurrentProcess()
	if err := windows.DuplicateHandle(current, serverProcess, current, &pinned,
		windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, 0); err != nil {
		return nil, errWindowsRelayPeer
	}
	pid, err := windows.GetProcessId(pinned)
	if err != nil || pid == 0 || !windowsRelayProcessAlive(pinned) {
		windows.CloseHandle(pinned)
		return nil, errWindowsRelayPeer
	}
	name := windowsRelayPipePrefix + hex.EncodeToString(nonce[:])
	security := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	pipe, err := windows.CreateNamedPipe(wide(name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, windowsRelayFrameLimit+4, windowsRelayFrameLimit+4, 1000, &security)
	if err != nil {
		windows.CloseHandle(pinned)
		return nil, err
	}
	return &windowsRelayHostPipe{name: name, pipe: pipe, process: pinned, pid: pid}, nil
}

func windowsRelayProcessAlive(process windows.Handle) bool {
	status, err := windows.WaitForSingleObject(process, 0)
	return err == nil && status == uint32(windows.WAIT_TIMEOUT)
}

func (host *windowsRelayHostPipe) close() {
	windows.CloseHandle(host.pipe)
	windows.CloseHandle(host.process)
}

func (host *windowsRelayHostPipe) matchesPeer() bool {
	var pid uint32
	return windowsRelayProcessAlive(host.process) && windows.GetNamedPipeClientProcessId(host.pipe, &pid) == nil &&
		pid == host.pid && windowsRelayProcessAlive(host.process)
}

// serve owns the endpoint until cancellation or the exact process exits.
// The handler receives the existing authority JSON inside its length frame.
// It must honor context and the liveness callback before committing or signing.
func (host *windowsRelayHostPipe) serve(ctx context.Context, handle func(context.Context, []byte, func() bool) ([]byte, error)) error {
	return host.serveWithLoss(ctx, handle, nil)
}

func (host *windowsRelayHostPipe) serveWithLoss(ctx context.Context, handle func(context.Context, []byte, func() bool) ([]byte, error), observeStop func()) error {
	return host.serveWithExchangeComplete(ctx, handle, observeStop, nil)
}

func (host *windowsRelayHostPipe) serveWithExchangeComplete(ctx context.Context, handle func(context.Context, []byte, func() bool) ([]byte, error), observeStop, exchangeComplete func()) error {
	defer func() {
		if observeStop != nil {
			observeStop()
		}
		host.close()
	}()
	if handle == nil {
		return errWindowsRelayPeer
	}
	for ctx.Err() == nil && windowsRelayProcessAlive(host.process) {
		_, err := host.overlapped(ctx, func(io *windows.Overlapped, _ *uint32) error {
			err := windows.ConnectNamedPipe(host.pipe, io)
			if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
				return nil
			}
			return err
		})
		if err != nil && !errors.Is(err, windows.ERROR_NO_DATA) {
			return err
		}
		// A client can close before ConnectNamedPipe completes. Clear the
		// half-closed instance without admitting that client or losing the listener.
		if err == nil && host.matchesPeer() {
			call, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
			host.exchange(call, handle)
			cancel()
		}
		disconnectErr := windows.DisconnectNamedPipe(host.pipe)
		if exchangeComplete != nil {
			exchangeComplete()
		}
		if disconnectErr != nil && !errors.Is(disconnectErr, windows.ERROR_PIPE_NOT_CONNECTED) {
			return disconnectErr
		}
	}
	return ctx.Err()
}

func (host *windowsRelayHostPipe) exchange(ctx context.Context, handle func(context.Context, []byte, func() bool) ([]byte, error)) {
	var frame [windowsRelayFrameLimit + 5]byte
	count, err := host.read(ctx, frame[:])
	if err != nil {
		return
	}
	if count <= 4 || count > windowsRelayFrameLimit+4 || binary.BigEndian.Uint32(frame[:4]) != count-4 ||
		!host.matchesPeer() || ctx.Err() != nil {
		return
	}
	reply, err := handle(ctx, frame[4:count], host.matchesPeer)
	if err != nil || len(reply) == 0 || len(reply) > windowsRelayFrameLimit || !host.matchesPeer() || ctx.Err() != nil {
		return
	}
	response := binary.BigEndian.AppendUint32(make([]byte, 0, len(reply)+4), uint32(len(reply)))
	response = append(response, reply...)
	count, err = host.write(ctx, response)
	if err != nil || int(count) != len(response) {
		return
	}
	// DisconnectNamedPipe discards unread response data. Keep the instance open
	// while the client reads and closes it, bounded by the same call deadline.
	_, _ = host.read(ctx, frame[:1])
}

func (host *windowsRelayHostPipe) read(ctx context.Context, data []byte) (uint32, error) {
	return host.transfer(ctx, data, windows.ReadFile)
}

func (host *windowsRelayHostPipe) write(ctx context.Context, data []byte) (uint32, error) {
	return host.transfer(ctx, data, windows.WriteFile)
}

func (host *windowsRelayHostPipe) transfer(ctx context.Context, data []byte,
	start func(windows.Handle, []byte, *uint32, *windows.Overlapped) error) (uint32, error) {
	// An overlapped operation can retain the slice's address after the syscall
	// returns. Force stack-backed data onto the heap and pin it until normal
	// completion or until cancellation has drained the pending I/O.
	var pin runtime.Pinner
	if len(data) != 0 {
		pin.Pin(&data[0])
		defer pin.Unpin()
	}
	return host.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return start(host.pipe, data, count, io)
	})
}

func (host *windowsRelayHostPipe) overlapped(ctx context.Context, start func(*windows.Overlapped, *uint32) error) (uint32, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	io := windows.Overlapped{HEvent: event}
	var count uint32
	if err := start(&io, &count); !errors.Is(err, windows.ERROR_IO_PENDING) {
		return count, err
	}
	handles := []windows.Handle{event}
	if host.process != 0 {
		handles = append(handles, host.process)
	}
	for ctx.Err() == nil {
		eventIndex, err := windows.WaitForMultipleObjects(handles, false, 50)
		if err != nil || eventIndex == windows.WAIT_OBJECT_0+1 {
			break
		}
		if eventIndex == windows.WAIT_OBJECT_0 {
			err := windows.GetOverlappedResult(host.pipe, &io, &count, false)
			return count, err
		}
	}
	_ = windows.CancelIoEx(host.pipe, &io)
	_ = windows.GetOverlappedResult(host.pipe, &io, &count, true)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return 0, errWindowsRelayPeer
}
