package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func fixtureWindowsRelayResidentPipe(t *testing.T, ctx context.Context, owner *windowsRelayResidentOwner, expected *windows.SID) (string, func()) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name := windowsRelayResidentName(owner.root)
	pipe, err := createWindowsRelayResidentPipe(name, user.User.Sid)
	if err != nil {
		t.Fatal(err)
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
	if err != nil {
		windows.CloseHandle(pipe)
		t.Fatal(err)
	}
	listening, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.CloseHandle(pipe)
		defer windows.CloseHandle(process)
		owner.serve(listening, &windowsRelayHostPipe{pipe: pipe, process: process}, expected)
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		<-done
	})
	t.Cleanup(stop)
	return name, stop
}

func fixtureWindowsRelayResidentRoundTrip(t *testing.T, ctx context.Context, name string, request []byte) ([]byte, error) {
	t.Helper()
	pipe := openFixtureWindowsRelaySnapshotClient(t, ctx, name)
	defer windows.CloseHandle(pipe)
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, windows.GetCurrentProcessId())
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	transport := &windowsRelayHostPipe{pipe: pipe, process: process}
	wrote, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.WriteFile(pipe, request, count, io)
	})
	if err != nil || wrote != uint32(len(request)) {
		t.Fatalf("fixture request write: %d, %v", wrote, err)
	}
	var reply [windowsRelayResidentFrame + 1]byte
	read, err := transport.overlapped(ctx, func(io *windows.Overlapped, count *uint32) error {
		return windows.ReadFile(pipe, reply[:], count, io)
	})
	return reply[:read], err
}

func fixtureWindowsRelayResidentRequest(t *testing.T, name string, operation byte, id [windowsRelayResidentID]byte) []byte {
	t.Helper()
	request := make([]byte, windowsRelayResidentFrame)
	request[0] = operation
	copy(request[1:windowsRelayResidentRoot], bytes.Repeat([]byte{9}, windowsRelayResidentNonce))
	root := name[strings.LastIndexByte(name, '.')+1:]
	if n, err := hex.Decode(request[windowsRelayResidentRoot:windowsRelayResidentRunID], []byte(root)); err != nil || n != 32 {
		t.Fatalf("fixture pipe name does not contain an exact root scope: %v", err)
	}
	copy(request[windowsRelayResidentRunID:], id[:])
	return request
}

func requireFixtureWindowsRelayResidentReply(t *testing.T, ctx context.Context, name string, operation byte, id [windowsRelayResidentID]byte,
	want windowsRelayResidentState, current [windowsRelayResidentID]byte) {
	t.Helper()
	request := fixtureWindowsRelayResidentRequest(t, name, operation, id)
	reply, err := fixtureWindowsRelayResidentRoundTrip(t, ctx, name, request)
	if err != nil || len(reply) != windowsRelayResidentFrame {
		t.Fatalf("fixture reply length=%d, err=%v", len(reply), err)
	}
	if windowsRelayResidentState(reply[0]) != want ||
		!bytes.Equal(reply[1:windowsRelayResidentRunID], request[1:windowsRelayResidentRunID]) ||
		!bytes.Equal(reply[windowsRelayResidentRunID:], current[:]) {
		t.Fatalf("incorrect state or binding in reply: %x", reply)
	}
}

func TestWindowsRelayResidentPrivatePipeStopsOnlyItsExactRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	zero := [windowsRelayResidentID]byte{}
	runID := [windowsRelayResidentID]byte{1}
	staleID := [windowsRelayResidentID]byte{2}
	launch := superviseWindowsRelayManagedLaunch(ctx, func(ctx context.Context) error {
		<-ctx.Done()
		return context.Cause(ctx)
	})
	allowDrain := make(chan struct{})
	// Delay completion until the fixture has observed Pending through the
	// private pipe. No installed Server or Manager process is involved.
	managed := superviseWindowsRelayManagedLaunch(ctx, func(ctx context.Context) error {
		<-ctx.Done()
		<-allowDrain
		return context.Cause(ctx)
	})
	defer func() {
		select {
		case <-allowDrain:
		default:
			close(allowDrain)
		}
		managed.cancel(context.Canceled)
		<-managed.done
		launch.cancel(context.Canceled)
		<-launch.done
	}()
	owner := &windowsRelayResidentOwner{root: t.TempDir(), life: ctx, run: &windowsRelayResidentRun{id: runID, launch: managed}}
	name, disconnect := fixtureWindowsRelayResidentPipe(t, ctx, owner, user.User.Sid)
	if alias := windowsRelayResidentName(strings.ToUpper(owner.root)); alias != name {
		t.Fatal("equivalent installation root changed the pipe name")
	}
	other := &windowsRelayResidentOwner{root: t.TempDir(), life: ctx, run: &windowsRelayResidentRun{id: staleID, launch: launch}}
	otherName, _ := fixtureWindowsRelayResidentPipe(t, ctx, other, user.User.Sid)
	if otherName == name {
		t.Fatal("distinct installation shares the pipe")
	}
	requireFixtureWindowsRelayResidentReply(t, ctx, name, windowsRelayResidentStatus, zero, windowsRelayResidentOwned, runID)
	requireFixtureWindowsRelayResidentReply(t, ctx, name, windowsRelayResidentStop, staleID, windowsRelayResidentUnavailable, zero)
	requireFixtureWindowsRelayResidentReply(t, ctx, otherName, windowsRelayResidentStop, runID, windowsRelayResidentUnavailable, zero)
	forged := fixtureWindowsRelayResidentRequest(t, name, windowsRelayResidentStop, staleID)
	if reply, err := fixtureWindowsRelayResidentRoundTrip(t, ctx, otherName, forged); len(reply) != 0 ||
		(!errors.Is(err, windows.ERROR_BROKEN_PIPE) && !errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)) {
		t.Fatalf("cross-root request with the recipient runtime ID was processed: %x, %v", reply, err)
	}
	requireFixtureWindowsRelayResidentReply(t, ctx, name, windowsRelayResidentStop, zero, windowsRelayResidentUnavailable, zero)
	requireFixtureWindowsRelayResidentReply(t, ctx, name, 3, runID, windowsRelayResidentUnavailable, zero)
	requireFixtureWindowsRelayResidentReply(t, ctx, name, windowsRelayResidentStatus, runID, windowsRelayResidentOwned, runID)
	requireFixtureWindowsRelayResidentReply(t, ctx, name, windowsRelayResidentStop, runID, windowsRelayResidentStopping, runID)
	close(allowDrain)
	if status, err := managed.wait(ctx); status != windowsRelayManagedStopDrained || err != nil {
		t.Fatalf("exact stop did not reach checked completion: %s, %v", status, err)
	}
	requireFixtureWindowsRelayResidentReply(t, ctx, name, windowsRelayResidentStatus, runID, windowsRelayResidentDrained, runID)
	requireFixtureWindowsRelayResidentReply(t, ctx, otherName, windowsRelayResidentStatus, zero, windowsRelayResidentOwned, staleID)

	disconnect()
	restarted := &windowsRelayResidentOwner{root: owner.root, life: ctx}
	restartedName, _ := fixtureWindowsRelayResidentPipe(t, ctx, restarted, user.User.Sid)
	requireFixtureWindowsRelayResidentReply(t, ctx, restartedName, windowsRelayResidentStatus, zero, windowsRelayResidentUnavailable, zero)
	requireFixtureWindowsRelayResidentReply(t, ctx, restartedName, windowsRelayResidentStop, runID, windowsRelayResidentUnavailable, zero)
}

func TestWindowsRelayResidentRejectsWrongPeerAndMalformedFrame(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	if foreign.Equals(user.User.Sid) {
		foreign, err = windows.CreateWellKnownSid(windows.WinLocalServiceSid)
		if err != nil {
			t.Fatal(err)
		}
	}
	zero := [windowsRelayResidentID]byte{}
	for _, tc := range []struct {
		expected *windows.SID
		size     int
	}{
		{foreign, 0},
		{user.User.Sid, -1},
		{user.User.Sid, 1},
	} {
		owner := &windowsRelayResidentOwner{root: t.TempDir(), life: ctx}
		name, _ := fixtureWindowsRelayResidentPipe(t, ctx, owner, tc.expected)
		frame := fixtureWindowsRelayResidentRequest(t, name, windowsRelayResidentStatus, zero)
		if tc.size < 0 {
			frame = frame[:len(frame)+tc.size]
		} else if tc.size > 0 {
			frame = append(frame, 0)
		}
		reply, err := fixtureWindowsRelayResidentRoundTrip(t, ctx, name, frame)
		if len(reply) != 0 || (!errors.Is(err, windows.ERROR_BROKEN_PIPE) && !errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)) {
			t.Fatalf("invalid private request received %d bytes, error %v", len(reply), err)
		}
	}
}

func TestWindowsRelayResidentSCMStopOwnsCancellationBeforeServiceExit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	managed := superviseWindowsRelayManagedLaunch(ctx, func(ctx context.Context) error {
		<-ctx.Done()
		return context.Cause(ctx)
	})
	owner := &windowsRelayResidentOwner{root: t.TempDir(), life: ctx, run: &windowsRelayResidentRun{id: [windowsRelayResidentID]byte{1}, launch: managed}}
	run := owner.beginShutdown()
	cancel()
	if run != managed {
		t.Fatal("SCM shutdown did not return the exact resident run")
	}
	if state, err := run.wait(t.Context()); state != windowsRelayManagedStopDrained || err != nil {
		t.Fatalf("service canceled before requesting the owned run's stop: %s, %v", state, err)
	}
}
