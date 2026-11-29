//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const relayFixturePipePrefix = `\\.\pipe\PawTalk.Test.RelayHost.`

func openRelayFixturePipe(name string) (windows.Handle, error) {
	return windows.CreateFile(wide(name), windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.SYNCHRONIZE,
		0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
}

func TestWindowsRelayAuthorityPipeRequiresIsolatedProcessACL(t *testing.T) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, descriptor string
		allowed          bool
	}{
		{"only-System", "O:SYD:P(A;;GA;;;SY)", true},
		{"shared-service-account", "O:SYD:P(A;;GA;;;SY)(A;;GA;;;LS)", false},
		{"inheritable-DACL", "O:SYD:(A;;GA;;;SY)", false},
		{"other-process-owner", "O:LSD:P(A;;GA;;;SY)", false},
		{"missing-DACL", "O:SY", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			descriptor, err := windows.SecurityDescriptorFromString(test.descriptor)
			if err != nil {
				t.Fatal(err)
			}
			if got := windowsRelayProcessSecurityMatches(descriptor, system); got != test.allowed {
				t.Fatalf("process access list accepted = %t, want %t", got, test.allowed)
			}
		})
	}
}

func TestWindowsRelayAuthorityPipeHelper(t *testing.T) {
	expectedHost := os.Getenv("PAWTALK_TEST_RELAY_AUTHORITY_HOST")
	if expectedHost == "" {
		return
	}
	hostPID, err := strconv.ParseUint(expectedHost, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	name := strings.TrimSpace(line)
	if err != nil || !strings.HasPrefix(name, windowsRelayPipePrefix) {
		t.Fatal("missing isolated authority pipe", err)
	}
	for _, request := range []string{"", `{"operation":"observe","request":{}}`} {
		func() {
			var peer windows.Handle
			for deadline := time.Now().Add(time.Second); ; time.Sleep(10 * time.Millisecond) {
				peer, err = openRelayFixturePipe(name)
				if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
					break
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(peer)
			var observedHost uint32
			if err := windows.GetNamedPipeServerProcessId(peer, &observedHost); err != nil || observedHost != uint32(hostPID) {
				t.Fatalf("expected scoped host PID %d, got %d: %v", hostPID, observedHost, err)
			}
			frame := binary.BigEndian.AppendUint32(nil, uint32(len(request)))
			frame = append(frame, request...)
			var size uint32
			if err := windows.WriteFile(peer, frame, &size, nil); err != nil || int(size) != len(frame) {
				t.Fatalf("write fixture frame: %d, %v", size, err)
			}
			var reply [128]byte
			err := windows.ReadFile(peer, reply[:], &size, nil)
			if request == "" {
				if !errors.Is(err, windows.ERROR_BROKEN_PIPE) && !errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
					t.Fatalf("invalid frame was not dropped: %v", err)
				}
				return
			}
			if err != nil || size < 4 || binary.BigEndian.Uint32(reply[:4]) != size-4 || string(reply[4:size]) != "{}" {
				t.Fatalf("authority response: %q, %v", reply[:size], err)
			}
		}()
	}
}

func TestWindowsRelayAuthorityPipeFramesPinnedChildAndWithdraws(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelayAuthorityPipeHelper$")
	child.Env = append(os.Environ(), "PAWTALK_TEST_RELAY_AUTHORITY_HOST="+strconv.Itoa(os.Getpid()))
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			cancel()
			_ = child.Wait()
		}
	}()
	process, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	if endpoint, err := newWindowsRelayHostPipe(t.TempDir(), process); !errors.Is(err, errWindowsRelayPeer) {
		if endpoint != nil {
			endpoint.close()
		}
		t.Fatalf("a regular child of the test process became a trusted Windows service: %v", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	host, err := bindWindowsRelayHostPipe(process, descriptor)
	if err != nil {
		t.Fatal(err)
	}
	// Win32 can leave the first instance disconnected but occupied when a
	// client drops it before the host enters ConnectNamedPipe.
	premature, err := openRelayFixturePipe(host.name)
	if err != nil {
		host.close()
		t.Fatal(err)
	}
	if err := windows.CloseHandle(premature); err != nil {
		host.close()
		t.Fatal(err)
	}
	received := make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		done <- host.serve(ctx, func(_ context.Context, request []byte, live func() bool) ([]byte, error) {
			if !live() {
				return nil, errWindowsRelayPeer
			}
			received <- string(request)
			return []byte("{}"), nil
		})
	}()
	var peer windows.Handle
	for deadline := time.Now().Add(time.Second); ; time.Sleep(10 * time.Millisecond) {
		peer, err = openRelayFixturePipe(host.name)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	var discarded [1]byte
	var size uint32
	peerErr := windows.ReadFile(peer, discarded[:], &size, nil)
	windows.CloseHandle(peer)
	if !errors.Is(peerErr, windows.ERROR_BROKEN_PIPE) && !errors.Is(peerErr, windows.ERROR_PIPE_NOT_CONNECTED) {
		t.Fatalf("wrong same-account peer was not disconnected: %v", peerErr)
	}
	if _, err := fmt.Fprintln(stdin, host.name); err != nil {
		t.Fatal(err)
	}
	stdin.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, errWindowsRelayPeer) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("authority endpoint remained live after process exit")
	}
	close(received)
	var requests []string
	for request := range received {
		requests = append(requests, request)
	}
	if len(requests) != 1 || requests[0] != `{"operation":"observe","request":{}}` {
		t.Fatalf("unexpected authority invocations: %q", requests)
	}
	if reopened, err := openRelayFixturePipe(host.name); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		if err == nil {
			windows.CloseHandle(reopened)
		}
		t.Fatalf("exited launch left an accessible endpoint: %v", err)
	}
}

func TestRelayHostPipePeerHelper(t *testing.T) {
	name := os.Getenv("PAWTALK_TEST_RELAY_HOST_PIPE")
	if name == "" {
		return
	}
	if !strings.HasPrefix(name, relayFixturePipePrefix) {
		t.Fatal("not a Relay host transport fixture endpoint")
	}
	expectedHost, err := strconv.ParseUint(os.Getenv("PAWTALK_TEST_RELAY_HOST_PID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := openRelayFixturePipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(peer)
	var hostPID uint32
	if err := windows.GetNamedPipeServerProcessId(peer, &hostPID); err != nil || hostPID != uint32(expectedHost) {
		t.Fatalf("expected host PID %d, got %d: %v", expectedHost, hostPID, err)
	}
	fmt.Println("connected")
	var frame [1]byte
	var size uint32
	if err := windows.ReadFile(peer, frame[:], &size, nil); err != nil || size != 1 || frame[0] != 1 {
		t.Fatalf("fixture did not receive host acknowledgment: %d, %v", size, err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

func TestRelayHostPipeBindsExactLiveProcess(t *testing.T) {
	for range 2 {
		name := fmt.Sprintf("%s%d.%d", relayFixturePipePrefix, os.Getpid(), time.Now().UnixNano())
		t.Run(name[len(`\\.\pipe\`):], func(t *testing.T) {
			user, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				t.Fatal(err)
			}
			// The fixture allows its test account. It does not configure a product
			// service identity or grant any real Relay authority.
			descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
			if err != nil {
				t.Fatal(err)
			}
			security := windows.SecurityAttributes{
				Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
				SecurityDescriptor: descriptor,
			}
			create := func() (windows.Handle, error) {
				return windows.CreateNamedPipe(wide(name), windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
					windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS,
					1, 256, 256, 1000, &security)
			}
			pipe, err := create()
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if pipe != windows.InvalidHandle {
					windows.CloseHandle(pipe)
				}
			}()
			if other, err := create(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_PIPE_BUSY) {
				if err == nil {
					windows.CloseHandle(other)
				}
				t.Fatalf("expected a duplicate endpoint to be rejected: %v", err)
			}

			// A different process with matching account access can connect. The
			// kernel PID distinguishes it from the supervised child before any data.
			other, err := openRelayFixturePipe(name)
			if err != nil {
				t.Fatal(err)
			}
			var otherPID uint32
			otherErr := windows.GetNamedPipeClientProcessId(pipe, &otherPID)
			windows.CloseHandle(other)
			if otherErr != nil || otherPID != uint32(os.Getpid()) {
				t.Fatalf("unrelated client PID = %d, %v", otherPID, otherErr)
			}
			if err := windows.DisconnectNamedPipe(pipe); err != nil {
				t.Fatal(err)
			}
			// Use the nonblocking ConnectNamedPipe form solely to arm the
			// fixture before its child is started. The product broker has no
			// Win32 pipe listener yet.
			var mode uint32 = windows.PIPE_READMODE_BYTE | windows.PIPE_NOWAIT
			if err := windows.SetNamedPipeHandleState(pipe, &mode, nil, nil); err != nil {
				t.Fatal(err)
			}
			if err := windows.ConnectNamedPipe(pipe, nil); !errors.Is(err, windows.ERROR_PIPE_LISTENING) {
				t.Fatalf("expected the pipe to listen again after disconnect: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, executable(), "-test.run=^TestRelayHostPipePeerHelper$")
			child.Env = append(os.Environ(), "PAWTALK_TEST_RELAY_HOST_PIPE="+name,
				"PAWTALK_TEST_RELAY_HOST_PID="+strconv.Itoa(os.Getpid()))
			child.Stderr = os.Stderr
			stdin, err := child.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if child.ProcessState == nil {
					cancel()
					_ = child.Wait()
				}
			}()
			process, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(child.Process.Pid))
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(process)
			expectedPID, err := windows.GetProcessId(process)
			if err != nil || expectedPID == 0 || otherPID == expectedPID {
				t.Fatalf("supervised process PID = %d, %v", expectedPID, err)
			}
			output := bufio.NewReader(stdout)
			if line, err := output.ReadString('\n'); err != nil || line != "connected\n" {
				details, _ := io.ReadAll(io.LimitReader(output, 4096))
				t.Fatalf("supervised peer did not connect: %q, %v\n%s", line, err, details)
			}
			if err := windows.ConnectNamedPipe(pipe, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
				t.Fatal(err)
			}
			var peerPID uint32
			if err := windows.GetNamedPipeClientProcessId(pipe, &peerPID); err != nil || peerPID != expectedPID {
				t.Fatalf("expected child PID %d, got %d: %v", expectedPID, peerPID, err)
			}
			if state, err := windows.WaitForSingleObject(process, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
				t.Fatalf("expected live child handle, got %d: %v", state, err)
			}
			var size uint32
			if err := windows.WriteFile(pipe, []byte{1}, &size, nil); err != nil || size != 1 {
				t.Fatalf("fixture acknowledgment: %d, %v", size, err)
			}
			if err := stdin.Close(); err != nil {
				t.Fatal(err)
			}
			if err := child.Wait(); err != nil {
				t.Fatal(err)
			}
			if state, err := windows.WaitForSingleObject(process, 0); err != nil || state != windows.WAIT_OBJECT_0 {
				t.Fatalf("expected exited child handle, got %d: %v", state, err)
			}
			if err := windows.CloseHandle(pipe); err != nil {
				t.Fatal(err)
			}
			pipe = windows.InvalidHandle
			if reopened, err := openRelayFixturePipe(name); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				if err == nil {
					windows.CloseHandle(reopened)
				}
				t.Fatalf("closed launch endpoint still available: %v", err)
			}
		})
	}
}
