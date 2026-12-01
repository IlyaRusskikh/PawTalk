package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const fixtureRelayParkName = windowsRelayParkPrefix + "0123456789abcdef0123456789abcdef"

func startFixtureSCMServer(t *testing.T, root string, args []string,
	run func(context.Context, string, windows.Handle) error, park func(context.Context, string, string, func()) error,
) (chan<- svc.ChangeRequest, <-chan svc.Status, <-chan uint32) {
	t.Helper()
	requests := make(chan svc.ChangeRequest, 2)
	status := make(chan svc.Status, 8)
	done := make(chan uint32, 1)
	t.Cleanup(func() {
		select {
		case requests <- svc.ChangeRequest{Cmd: svc.Stop}:
		default:
		}
	})
	go func() { _, code := (&service{"server", root}).execute(args, requests, status, run, park); done <- code }()
	return requests, status, done
}

func requireFixtureSCMEvent[T comparable](t *testing.T, updates <-chan T, expected T) {
	t.Helper()
	select {
	case value := <-updates:
		if value != expected {
			t.Fatalf("got %v, want %v", value, expected)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %v", expected)
	}
}

func rejectFixtureCommunity(context.Context, string, windows.Handle) error {
	panic("park request entered ordinary Server launch")
}

func rejectFixturePark(context.Context, string, string, func()) error {
	panic("ordinary request entered Relay park")
}

func TestWindowsRelaySCMWrapperParksOnlyExactRequest(t *testing.T) {
	root := t.TempDir()
	name := serviceName("server", root)
	for _, args := range [][]string{
		{windowsRelayParkArgument},
		{name, windowsRelayParkArgument},
		{name, windowsRelayParkArgument, fixtureRelayParkName, "unexpected"},
		{name, "other", windowsRelayParkArgument, fixtureRelayParkName},
		{name, strings.ToUpper(windowsRelayParkArgument), fixtureRelayParkName},
		{name, "relay-park-v2", fixtureRelayParkName},
		{"PawTalk unrelated", windowsRelayParkArgument, fixtureRelayParkName},
		{name, windowsRelayParkArgument, windowsRelayParkPrefix + strings.Repeat("F", 32)},
	} {
		_, status, done := startFixtureSCMServer(t, root, args, rejectFixtureCommunity, rejectFixturePark)
		requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
		requireFixtureSCMEvent(t, done, uint32(1))
	}
	_, status, done := startFixtureSCMServer(t, root, []string{name, windowsRelayParkArgument, fixtureRelayParkName},
		rejectFixtureCommunity, func(context.Context, string, string, func()) error { return errWindowsRelayPark })
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, done, uint32(1))
	select {
	case unexpected := <-status:
		t.Fatalf("unverified park reported %v", unexpected)
	default:
	}
}

func TestWindowsRelaySCMWrapperReportsReadyAndCancelsPark(t *testing.T) {
	for _, control := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		root := t.TempDir()
		args := []string{serviceName("server", root), windowsRelayParkArgument, fixtureRelayParkName}
		ack := make(chan struct{})
		requests, status, done := startFixtureSCMServer(t, root, args, rejectFixtureCommunity,
			func(ctx context.Context, actualRoot, name string, ready func()) error {
				if actualRoot != root || name != fixtureRelayParkName {
					return errWindowsRelayPark
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-ack:
					ready()
				}
				<-ctx.Done()
				return ctx.Err()
			})
		pending := svc.Status{State: svc.StartPending, WaitHint: 30000}
		requireFixtureSCMEvent(t, status, pending)
		requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
		requireFixtureSCMEvent(t, status, pending)
		close(ack)
		requireFixtureSCMEvent(t, status, svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown})
		requests <- svc.ChangeRequest{Cmd: control}
		requireFixtureSCMEvent(t, status, svc.Status{State: svc.StopPending, WaitHint: 30000})
		requireFixtureSCMEvent(t, done, uint32(0))
	}
}

func TestWindowsRelaySCMWrapperDoesNotFallBackAfterParkLoss(t *testing.T) {
	root := t.TempDir()
	args := []string{serviceName("server", root), windowsRelayParkArgument, fixtureRelayParkName}
	lost := make(chan struct{})
	_, status, done := startFixtureSCMServer(t, root, args, rejectFixtureCommunity,
		func(ctx context.Context, _ string, _ string, ready func()) error {
			ready()
			select {
			case <-ctx.Done():
			case <-lost:
			}
			return errWindowsRelayPark
		})
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown})
	close(lost)
	requireFixtureSCMEvent(t, done, uint32(1))
}

func openFixtureExclusiveRelayFence(root string) (windows.Handle, error) {
	return windows.CreateFile(wide(windowsRelayParkFencePath(root)), windows.GENERIC_READ, 0, nil,
		windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func TestWindowsRelaySCMWrapperGuardsOrdinaryLaunch(t *testing.T) {
	root := t.TempDir()
	args := []string{serviceName("server", root)}
	if err := os.MkdirAll(filepath.Dir(windowsRelayParkFencePath(root)), 0700); err != nil {
		t.Fatal(err)
	}
	fence, err := openFixtureExclusiveRelayFence(root)
	if err != nil {
		t.Fatal(err)
	}
	_, status, done := startFixtureSCMServer(t, root, args, rejectFixtureCommunity, rejectFixturePark)
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, done, uint32(1))
	windows.CloseHandle(fence)

	childJob := make(chan windows.Handle, 1)
	releaseChild := make(chan struct{})
	_, status, done = startFixtureSCMServer(t, root, nil,
		func(ctx context.Context, _ string, job windows.Handle) error {
			childJob <- job
			select {
			case <-ctx.Done():
			case <-releaseChild:
			}
			return nil
		}, rejectFixturePark)
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.StartPending, WaitHint: 30000})
	requireFixtureSCMEvent(t, status, svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown})
	var job windows.Handle
	select {
	case job = <-childJob:
	case <-time.After(5 * time.Second):
		t.Fatal("ordinary launch did not get a Job")
	}
	if handle, err := openFixtureExclusiveRelayFence(root); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if err == nil {
			windows.CloseHandle(handle)
		}
		t.Fatalf("ordinary launch did not hold the shared fence: %v", err)
	}
	close(releaseChild)
	requireFixtureSCMEvent(t, done, uint32(1))
	if _, err := windows.WaitForSingleObject(job, 0); !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Fatalf("ordinary Job handle remained available after wrapper exit: %v", err)
	}
	if handle, err := openFixtureExclusiveRelayFence(root); err != nil {
		t.Fatal(err)
	} else {
		windows.CloseHandle(handle)
	}
}

func TestWindowsRelayParkPipeFixtureProcess(t *testing.T) {
	if len(os.Args) != 5 || os.Args[2] != "--" {
		return
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	service, err := windows.CreateWellKnownSid(windows.WinLocalServiceSid)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	parked := false
	err = windowsRelayParkClient(ctx, os.Args[3], func(pipe windows.Handle) bool {
		return windowsRelayParkPipeSecurity(pipe, owner.User.Sid, service)
	}, func() { parked = true })
	if !errors.Is(err, errWindowsRelayPark) || parked != (os.Args[4] == "ready") {
		t.Fatalf("unexpected readiness or lease-loss result: %t, %v", parked, err)
	}
}

func TestWindowsRelayParkPipeRequiresExactOfferAndLiveLease(t *testing.T) {
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"ready", "wrong-offer", "wrong-pipe-acl"} {
		t.Run(mode, func(t *testing.T) {
			sid := owner.User.Sid.String()
			sddl := "O:" + sid + "D:P(A;;GA;;;" + sid + ")(A;;0x00120183;;;LS)"
			if mode == "wrong-pipe-acl" {
				sddl += "(A;;GR;;;BU)"
			}
			descriptor, err := windows.SecurityDescriptorFromString(sddl)
			if err != nil {
				t.Fatal(err)
			}
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				t.Fatal(err)
			}
			name := windowsRelayParkPrefix + hex.EncodeToString(nonce[:])
			security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
				SecurityDescriptor: descriptor}
			pipe, err := windows.CreateNamedPipe(wide(name),
				windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
				windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 16, 16, 1000, &security)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if pipe != 0 {
					windows.CloseHandle(pipe)
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable(), "-test.run=^TestWindowsRelayParkPipeFixtureProcess$", "--", name, mode)
			command.Stderr = os.Stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := command.Wait(); err != nil {
					t.Errorf("park pipe fixture process: %v", err)
				}
			}()
			process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(command.Process.Pid))
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(process)
			transport := &windowsRelayHostPipe{pipe: pipe, process: process}
			if mode != "wrong-pipe-acl" {
				_, err := transport.overlapped(ctx, func(io *windows.Overlapped, _ *uint32) error {
					return windows.ConnectNamedPipe(pipe, io)
				})
				if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
					t.Fatal(err)
				}
				offer := []byte(windowsRelayParkOffer)
				if mode == "wrong-offer" {
					offer = append(offer, 'X')
				}
				written, err := transport.write(ctx, offer)
				if err != nil || written != uint32(len(offer)) {
					t.Fatalf("failed to send fixture offer: %d, %v", written, err)
				}
			}
			if mode == "ready" {
				var reply [16]byte
				count, err := transport.read(ctx, reply[:])
				if err != nil || string(reply[:count]) != windowsRelayParkReady {
					t.Fatalf("incorrect fixture ready response: %q, %v", reply[:count], err)
				}
				windows.CloseHandle(pipe)
				pipe = 0
			} else if event, err := windows.WaitForSingleObject(process, 5000); err != nil || event != windows.WAIT_OBJECT_0 {
				t.Fatalf("invalid parked lease did not terminate: %d, %v", event, err)
			}
		})
	}
}

func TestWindowsRelayParkPipeCompletesPendingReadWithoutProcessHandle(t *testing.T) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	name := wide(windowsRelayParkPrefix + hex.EncodeToString(nonce[:]))
	server, err := windows.CreateNamedPipe(name,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 16, 16, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(server)
	client, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(client)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	transport := &windowsRelayHostPipe{pipe: server}
	data := make([]byte, len(windowsRelayParkOffer))
	var pin runtime.Pinner
	pin.Pin(&data[0])
	defer pin.Unpin()
	count, err := transport.overlapped(ctx, func(io *windows.Overlapped, read *uint32) error {
		err := windows.ReadFile(server, data, read, io)
		if !errors.Is(err, windows.ERROR_IO_PENDING) {
			t.Errorf("empty pipe did not create pending I/O: %v", err)
			return err
		}
		var written uint32
		if writeErr := windows.WriteFile(client, []byte(windowsRelayParkOffer), &written, nil); writeErr != nil || written != uint32(len(data)) {
			t.Errorf("could not complete pending read: %d bytes, %v", written, writeErr)
			cancel()
		}
		return err
	})
	if err != nil || count != uint32(len(data)) || string(data) != windowsRelayParkOffer {
		t.Fatalf("event-only wait lost completed read: %d bytes, %v", count, err)
	}
	timeout, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if count, err := transport.read(timeout, data); count != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("event-only wait did not honor deadline: %d bytes, %v", count, err)
	}
}
