package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsRelayJobSnapshotFirstInstanceDoesNotGrantCreatorDataAccess(t *testing.T) {
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	client, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	if owner.User.Sid.Equals(client) {
		client, err = windows.CreateWellKnownSid(windows.WinLocalServiceSid)
		if err != nil {
			t.Fatal(err)
		}
	}
	name := windowsRelayJobSnapshotName(t.TempDir())
	pipe, err := createWindowsRelayJobSnapshotPipe(name, owner.User.Sid, client)
	if err != nil {
		t.Fatalf("first instance with client-only ACL could not be created: %v", err)
	}
	defer windows.CloseHandle(pipe)
	if second, err := createWindowsRelayJobSnapshotPipe(name, owner.User.Sid, client); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if err == nil {
			windows.CloseHandle(second)
		}
		t.Fatalf("non-first server instance result: %v", err)
	}
	if handle, err := windows.CreateFile(wide(name), windowsRelayJobSnapshotAccess, 0, nil, windows.OPEN_EXISTING, 0, 0); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if err == nil {
			windows.CloseHandle(handle)
		}
		t.Fatalf("creator unexpectedly obtained client data access: %v", err)
	}
}

func openFixtureWindowsRelaySnapshotClient(t *testing.T, ctx context.Context, name string) windows.Handle {
	t.Helper()
	for {
		handle, err := windows.CreateFile(wide(name), windowsRelayJobSnapshotAccess, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			mode := uint32(windows.PIPE_READMODE_MESSAGE)
			if err := windows.SetNamedPipeHandleState(handle, &mode, nil, nil); err != nil {
				windows.CloseHandle(handle)
				t.Fatal(err)
			}
			return handle
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func sendFixtureWindowsRelaySnapshot(t *testing.T, ctx context.Context, transport *windowsRelayHostPipe, request []byte) ([]byte, error) {
	t.Helper()
	written, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(transport.pipe, request, count, io)
	})
	if err != nil || int(written) != len(request) {
		t.Fatalf("fixture request could not be written: %d, %v", written, err)
	}
	var reply [windowsRelayJobSnapshotReplyBytes + 1]byte
	read, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(transport.pipe, reply[:], count, io)
	})
	return reply[:read], err
}

func TestWindowsRelayJobSnapshotServesOnlyExactRequestFromIdentifiedPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	if owner.User.Sid.Equals(foreign) {
		foreign, err = windows.CreateWellKnownSid(windows.WinLocalServiceSid)
		if err != nil {
			t.Fatal(err)
		}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	defer windows.TerminateJobObject(job, 1)
	childStarted := make(chan windows.Handle, 1)
	childDone := make(chan error, 1)
	command := exec.Command(executable(), "-test.run=^TestWindowsRelayEnrollmentPublicationFixtureProcess$", "--", "member", t.TempDir())
	go func() {
		childDone <- runWindowsServerJobCommandObserved(ctx, command, job, func(child windows.Handle) { childStarted <- child })
	}()
	var child windows.Handle
	select {
	case child = <-childStarted:
	case err := <-childDone:
		t.Fatalf("fixture controller did not start: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		_ = windows.TerminateJobObject(job, 1)
		<-childDone
	}()
	pid, err := windows.GetProcessId(child)
	if err != nil || pid == 0 {
		t.Fatalf("fixture child not pinned: %v", err)
	}
	current, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(current)

	for _, variant := range []string{"short", "oversized", "wrong-peer", "ready"} {
		t.Run(variant, func(t *testing.T) {
			name := windowsRelayJobSnapshotName(t.TempDir())
			server, err := createWindowsRelayJobSnapshotPipe(name, owner.User.Sid, owner.User.Sid)
			if err != nil {
				t.Fatal(err)
			}
			expected := owner.User.Sid
			if variant == "wrong-peer" {
				expected = foreign
			}
			scope, end := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer windows.CloseHandle(server)
				serveWindowsRelayJobSnapshots(scope, server, child, job, expected)
			}()
			defer func() {
				end()
				<-done
			}()
			pipe := openFixtureWindowsRelaySnapshotClient(t, scope, name)
			defer windows.CloseHandle(pipe)
			transport := &windowsRelayHostPipe{pipe: pipe, process: current}
			nonce := bytes.Repeat([]byte{3}, windowsRelayJobSnapshotNonceBytes)
			switch variant {
			case "short":
				nonce = nonce[:len(nonce)-1]
			case "oversized":
				nonce = append(nonce, 4)
			}
			reply, err := sendFixtureWindowsRelaySnapshot(t, scope, transport, nonce)
			if variant != "ready" {
				if len(reply) != 0 || (!errors.Is(err, windows.ERROR_BROKEN_PIPE) && !errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)) {
					t.Fatalf("invalid request received snapshot bytes = %d, error = %v", len(reply), err)
				}
				return
			}
			if err != nil || len(reply) != windowsRelayJobSnapshotReplyBytes ||
				!bytes.Equal(reply[:len(nonce)], nonce) || binary.BigEndian.Uint32(reply[len(nonce):]) != pid ||
				binary.BigEndian.Uint64(reply[len(nonce)+4:]) != uint64(job) {
				t.Fatalf("incorrect snapshot length or context: %d, %v", len(reply), err)
			}
			if _, err := windows.WaitForSingleObject(child, 0); err != nil {
				t.Fatalf("controller handle was released before acknowledgement: %v", err)
			}
			if wrote, err := transport.overlapped(scope, func(io *windows.Overlapped, count *uint32) error {
				return windows.WriteFile(pipe, []byte{1}, count, io)
			}); err != nil || wrote != 1 {
				t.Fatalf("reader could not acknowledge: %d, %v", wrote, err)
			}
		})
	}
}
