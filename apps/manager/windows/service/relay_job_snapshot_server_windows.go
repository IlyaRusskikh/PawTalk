package main

import (
	"context"
	"encoding/binary"
	"errors"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsRelayJobSnapshotAccess = 0x00120183
const windowsRelayJobSnapshotNonceBytes = 16
const windowsRelayJobSnapshotReplyBytes = windowsRelayJobSnapshotNonceBytes + 4 + 8

var windowsRelayImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

func windowsRelayJobSnapshotName(root string) string {
	return `\\.\pipe\PawTalk.Relay.JobSnapshot.` + strings.TrimPrefix(serviceName("server", root), "PawTalkServer-")
}

type windowsRelayJobSnapshots struct {
	mu     sync.Mutex
	closed bool
	cancel context.CancelFunc
	done   chan struct{}
}

func (snapshots *windowsRelayJobSnapshots) start(ctx context.Context, root string, child, job windows.Handle) {
	snapshots.mu.Lock()
	defer snapshots.mu.Unlock()
	if snapshots.closed || snapshots.done != nil || ctx.Err() != nil || !windowsRelayProcessAlive(child) {
		return
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	system, systemErr := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil || systemErr != nil || !user.User.Sid.IsWellKnown(windows.WinLocalServiceSid) {
		return
	}
	pipe, err := createWindowsRelayJobSnapshotPipe(windowsRelayJobSnapshotName(root), user.User.Sid, system)
	if err != nil {
		return
	}
	var process windows.Handle
	current := windows.CurrentProcess()
	if err := windows.DuplicateHandle(current, child, current, &process, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		windows.CloseHandle(pipe)
		return
	}
	ctx, snapshots.cancel = context.WithCancel(ctx)
	snapshots.done = make(chan struct{})
	go func(done chan struct{}) {
		defer close(done)
		defer windows.CloseHandle(pipe)
		defer windows.CloseHandle(process)
		serveWindowsRelayJobSnapshots(ctx, pipe, process, job, system)
	}(snapshots.done)
}

func (snapshots *windowsRelayJobSnapshots) close() {
	snapshots.mu.Lock()
	snapshots.closed = true
	if snapshots.cancel != nil {
		snapshots.cancel()
	}
	done := snapshots.done
	snapshots.mu.Unlock()
	if done != nil {
		<-done
	}
}

func createWindowsRelayJobSnapshotPipe(name string, owner, client *windows.SID) (windows.Handle, error) {
	descriptor, err := windows.SecurityDescriptorFromString("O:" + owner.String() + "D:P(A;;0x00120183;;;" + client.String() + ")")
	if err != nil {
		return 0, err
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	return windows.CreateNamedPipe(wide(name),
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, windowsRelayJobSnapshotReplyBytes, windowsRelayJobSnapshotNonceBytes, 1000, &security)
}

func serveWindowsRelayJobSnapshots(ctx context.Context, pipe, process, job windows.Handle, client *windows.SID) {
	pid, err := windows.GetProcessId(process)
	if err != nil || pid == 0 || job == 0 {
		return
	}
	transport := &windowsRelayHostPipe{pipe: pipe, process: process}
	for ctx.Err() == nil && windowsRelayProcessAlive(process) {
		_, err := transport.overlapped(ctx, func(io *windows.Overlapped, _ *uint32) error {
			err := windows.ConnectNamedPipe(pipe, io)
			if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
				return nil
			}
			return err
		})
		if err != nil && !errors.Is(err, windows.ERROR_NO_DATA) {
			return
		}
		if err == nil {
			call, cancel := context.WithTimeout(ctx, windowsRelayCallLimit)
			exchangeWindowsRelayJobSnapshot(call, transport, pid, job, client)
			cancel()
		}
		if err := windows.DisconnectNamedPipe(pipe); err != nil && !errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return
		}
	}
}

func exchangeWindowsRelayJobSnapshot(ctx context.Context, transport *windowsRelayHostPipe, pid uint32, job windows.Handle, client *windows.SID) {
	var request [windowsRelayJobSnapshotNonceBytes + 1]byte
	read, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(transport.pipe, request[:], count, io)
	})
	if err != nil || read != windowsRelayJobSnapshotNonceBytes || ctx.Err() != nil ||
		!windowsRelayPipeClientIs(transport.pipe, client) {
		return
	}
	var assigned int32
	inJob, _, _ := windowsRelayIsProcessInJob.Call(uintptr(transport.process), uintptr(job), uintptr(unsafe.Pointer(&assigned)))
	if inJob == 0 || assigned == 0 || ctx.Err() != nil || !windowsRelayProcessAlive(transport.process) {
		return
	}
	var reply [windowsRelayJobSnapshotReplyBytes]byte
	copy(reply[:windowsRelayJobSnapshotNonceBytes], request[:])
	binary.BigEndian.PutUint32(reply[windowsRelayJobSnapshotNonceBytes:], pid)
	binary.BigEndian.PutUint64(reply[windowsRelayJobSnapshotNonceBytes+4:], uint64(job))
	written, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(transport.pipe, reply[:], count, io)
	})
	runtime.KeepAlive(reply)
	if err != nil || written != windowsRelayJobSnapshotReplyBytes {
		return
	}
	// DisconnectNamedPipe may discard unread bytes. Hold both objects until
	// the client has read and validated the response or its request ends.
	var ack [2]byte
	read, err = transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(transport.pipe, ack[:], count, io)
	})
	if err != nil || read != 1 || ack[0] != 1 {
		return
	}
}

func windowsRelayPipeClientIs(pipe windows.Handle, expected *windows.SID) bool {
	return windowsRelayPipeTokenAllowed(pipe, func(token windows.Token) bool {
		user, err := token.GetTokenUser()
		return err == nil && user.User.Sid.Equals(expected)
	})
}

func windowsRelayPipeTokenAllowed(pipe windows.Handle, authorize func(windows.Token) bool) bool {
	result := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		releaseThread := true
		defer func() {
			if releaseThread {
				runtime.UnlockOSThread()
			}
		}()
		ok, _, _ := windowsRelayImpersonateNamedPipeClient.Call(uintptr(pipe))
		if ok == 0 {
			result <- false
			return
		}
		var token windows.Token
		thread, err := windows.GetCurrentThread()
		allowed := false
		if err == nil && windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &token) == nil {
			allowed = authorize(token)
			token.Close()
		}
		if err := windows.RevertToSelf(); err != nil {
			// Exit this goroutine with the thread locked. The runtime discards
			// the thread instead of reusing the impersonated identity.
			releaseThread = false
			allowed = false
		}
		result <- allowed
	}()
	return <-result
}
