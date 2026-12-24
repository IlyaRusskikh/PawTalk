package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestRelayWindowsStartupTransportUsesFramedAuthorityAndChecksPipeOwner(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	wrongOwner, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	if wrongOwner.Equals(user.User.Sid) {
		wrongOwner, err = windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			t.Fatal(err)
		}
	}
	fixture := func(t *testing.T) (string, windows.Handle) {
		t.Helper()
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			t.Fatal(err)
		}
		name := relayWindowsPipePrefix + hex.EncodeToString(nonce[:])
		descriptor, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() +
			"D:P(A;;GA;;;" + user.User.Sid.String() + ")")
		if err != nil {
			t.Fatal(err)
		}
		security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: descriptor}
		pipe, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(name),
			windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
			windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS,
			1, relayWindowsFrameLimit+4, relayWindowsFrameLimit+4, 1000, &security)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(pipe) })
		return name, pipe
	}

	t.Run("wrong-pipe-owner", func(t *testing.T) {
		name, _ := fixture(t)
		transport, err := relayWindowsTransportForProcess(name, windows.CurrentProcess(), wrongOwner)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(transport.host)
		if _, err := transport.observe(t.Context(), relayHostObservationRequest{}); !errors.Is(err, errRelayHostObservationDenied) {
			t.Fatalf("wrong Windows pipe owner was accepted: %v", err)
		}
	})

	t.Run("back-to-back-requests-wait-for-host-disconnect", func(t *testing.T) {
		name, pipe := fixture(t)
		transport, err := relayWindowsTransportForProcess(name, windows.CurrentProcess(), user.User.Sid)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(transport.host)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		allowDisconnect := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- serveWindowsRelayHandoffFixture(ctx, pipe, allowDisconnect)
		}()
		request := relayHostObservationRequest{Nonce: strings.Repeat("c", 64)}
		if reply, err := transport.observe(ctx, request); err != nil || reply.MAC != strings.Repeat("a", 64) {
			t.Fatalf("first request failed: %v", err)
		}
		busy, err := windows.CreateFile(windows.StringToUTF16Ptr(name), windows.FILE_READ_DATA,
			0, nil, windows.OPEN_EXISTING, 0, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			if err == nil {
				windows.CloseHandle(busy)
			}
			t.Fatalf("expected prior instance to remain busy until host disconnect: %v", err)
		}
		finished := make(chan error, 1)
		go func() {
			reply, err := transport.observe(ctx, request)
			if err == nil && reply.MAC != strings.Repeat("a", 64) {
				err = errors.New("unexpected response to second request")
			}
			finished <- err
		}()
		select {
		case err := <-finished:
			t.Fatalf("second request finished before the host disconnected: %v", err)
		case <-time.After(60 * time.Millisecond):
		}
		close(allowDisconnect)
		select {
		case err := <-finished:
			if err != nil {
				t.Fatalf("second request failed after host disconnect: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("the second request could not connect")
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("host did not complete both consecutive requests")
		}
	})

	t.Run("busy-connect-honors-deadline", func(t *testing.T) {
		name, _ := fixture(t)
		transport, err := relayWindowsTransportForProcess(name, windows.CurrentProcess(), user.User.Sid)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(transport.host)
		peer, err := windows.CreateFile(windows.StringToUTF16Ptr(name), windows.FILE_READ_DATA,
			0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(peer)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		defer cancel()
		if _, err := transport.observe(ctx, relayHostObservationRequest{}); !errors.Is(err, errRelayHostObservationDenied) ||
			!errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("busy pipe did not honor connect deadline: exchange = %v, context = %v", err, ctx.Err())
		}
	})

	t.Run("accepted-pipe-withheld-reply-honors-deadline", func(t *testing.T) {
		name, pipe := fixture(t)
		transport, err := relayWindowsTransportForProcess(name, windows.CurrentProcess(), user.User.Sid)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(transport.host)
		release := make(chan struct{})
		ready := make(chan error, 1)
		go func() {
			if err := windows.ConnectNamedPipe(pipe, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
				ready <- err
				return
			}
			var frame [relayWindowsFrameLimit + 4]byte
			var n uint32
			ready <- windows.ReadFile(pipe, frame[:], &n, nil)
			<-release
		}()
		defer close(release)
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		result := make(chan struct {
			err     error
			elapsed time.Duration
		}, 1)
		started := time.Now()
		go func() {
			_, err := transport.exchangeFrame(ctx, []byte(`{"operation":"capacity-wait"}`))
			result <- struct {
				err     error
				elapsed time.Duration
			}{err, time.Since(started)}
		}()
		select {
		case err := <-ready:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("the Host did not read the accepted request")
		}
		select {
		case completed := <-result:
			// Windows file deadlines can wake just before the context timer is
			// observed. Require the withheld read to wait until near the deadline
			// and then deny, regardless of which timer wins that race.
			if !errors.Is(completed.err, errRelayHostObservationDenied) ||
				completed.elapsed < 200*time.Millisecond || completed.elapsed > time.Second {
				t.Fatalf("withheld Host reply escaped deadline: exchange = %v, context = %v, elapsed = %v",
					completed.err, ctx.Err(), completed.elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("accepted Windows pipe read remained blocked after its deadline")
		}
	})

	for _, test := range []struct {
		name, response string
		allowed        bool
	}{
		{"valid", `{"mac":"` + strings.Repeat("a", 64) + `"}`, true},
		{"duplicate-mac", `{"mac":"` + strings.Repeat("a", 64) + `","mac":"` + strings.Repeat("b", 64) + `"}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			name, pipe := fixture(t)
			transport, err := relayWindowsTransportForProcess(name, windows.CurrentProcess(), user.User.Sid)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(transport.host)
			request := relayHostObservationRequest{Nonce: strings.Repeat("c", 64)}
			captured := make(chan []byte, 1)
			done := make(chan error, 1)
			go func() {
				var frame [relayWindowsFrameLimit + 4]byte
				var n uint32
				if err := windows.ConnectNamedPipe(pipe, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
					done <- err
					return
				}
				if err := windows.ReadFile(pipe, frame[:], &n, nil); err != nil {
					done <- err
					return
				}
				captured <- append([]byte(nil), frame[:n]...)
				response := binary.BigEndian.AppendUint32(nil, uint32(len(test.response)))
				response = append(response, test.response...)
				if err := windows.WriteFile(pipe, response, &n, nil); err != nil {
					done <- err
					return
				}
				err := windows.ReadFile(pipe, frame[:1], &n, nil)
				if errors.Is(err, windows.ERROR_BROKEN_PIPE) {
					err = nil
				}
				done <- err
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			reply, err := transport.observe(ctx, request)
			if test.allowed {
				if err != nil || reply.MAC != strings.Repeat("a", 64) {
					t.Fatalf("Windows authority frame was not accepted: %v", err)
				}
			} else if !errors.Is(err, errRelayHostObservationDenied) {
				t.Fatalf("invalid Windows frame was not rejected: %v", err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("Windows fixture did not observe client closure")
			}
			frame := <-captured
			var decoded struct {
				Operation string
				Request   relayHostObservationRequest
			}
			if len(frame) < 4 || binary.BigEndian.Uint32(frame[:4]) != uint32(len(frame)-4) ||
				json.Unmarshal(frame[4:], &decoded) != nil || decoded.Operation != "observe" || decoded.Request != request {
				t.Fatalf("unexpected existing authority request: %q", frame)
			}
		})
	}
}

func serveWindowsRelayHandoffFixture(ctx context.Context, pipe windows.Handle, allowDisconnect <-chan struct{}) error {
	response := []byte(`{"mac":"` + strings.Repeat("a", 64) + `"}`)
	reply := append(binary.BigEndian.AppendUint32(nil, uint32(len(response))), response...)
	for requestCount := range 2 {
		if err := windows.ConnectNamedPipe(pipe, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			return err
		}
		var frame [relayWindowsFrameLimit + 4]byte
		var n uint32
		if err := windows.ReadFile(pipe, frame[:], &n, nil); err != nil {
			return err
		}
		if n <= 4 || binary.BigEndian.Uint32(frame[:4]) != n-4 {
			return errors.New("invalid authority frame in handoff fixture")
		}
		if err := windows.WriteFile(pipe, reply, &n, nil); err != nil {
			return err
		}
		if err := windows.ReadFile(pipe, frame[:1], &n, nil); !errors.Is(err, windows.ERROR_BROKEN_PIPE) {
			return errors.New("client did not close the finished authority stream")
		}
		if requestCount == 0 {
			select {
			case <-allowDisconnect:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err := windows.DisconnectNamedPipe(pipe); err != nil {
			return err
		}
	}
	return nil
}
