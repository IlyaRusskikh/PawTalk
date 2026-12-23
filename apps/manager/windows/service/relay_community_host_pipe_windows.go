package main

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCommunityHostPipe = errors.New("ordinary Community Server Host pipe could not be bound")

// This endpoint is a transport prerequisite only. The resident Manager creates
// it for a pinned ordinary Community process; it cannot authorize commands.
// The ordinary SCM Go grandchild must never be passed to newWindowsRelayHostPipe:
// that constructor requires the separate Relay launch's SYSTEM-only process DACL.
type windowsRelayCommunityHostPipe struct {
	transport  *windowsRelayHostPipe
	process    *windowsRelayCommunityProcess
	lossReason atomic.Uint32
}

func newWindowsRelayCommunityHostPipe(process *windowsRelayCommunityProcess) (*windowsRelayCommunityHostPipe, error) {
	if process == nil || process.root == "" || process.service == nil || process.image == nil || !process.live() {
		return nil, errWindowsRelayCommunityHostPipe
	}
	if _, err := localWindowsRelaySystem(); err != nil {
		return nil, errWindowsRelayCommunityHostPipe
	}
	service, err := windowsRelayParkServiceSID(process.root)
	if err != nil || !process.service.Equals(service) {
		return nil, errWindowsRelayCommunityHostPipe
	}
	// Restrict the pipe to this service SID. FILE_GENERIC_WRITE is deliberately
	// absent because it includes FILE_CREATE_PIPE_INSTANCE. Exact PID checking
	// below rejects any other process carrying the same service SID.
	descriptor, err := windows.SecurityDescriptorFromString(
		"O:SYD:P(A;;GA;;;SY)(A;;0x00120183;;;" + process.service.String() + ")")
	if err != nil {
		return nil, errWindowsRelayCommunityHostPipe
	}
	transport, err := bindWindowsRelayHostPipe(process.server, descriptor)
	if err != nil {
		return nil, errors.Join(errWindowsRelayCommunityHostPipe, err)
	}
	transport.root = process.root
	if !process.live() || !transport.matchesPinnedProcess() {
		transport.close()
		return nil, errWindowsRelayCommunityHostPipe
	}
	return &windowsRelayCommunityHostPipe{transport: transport, process: process}, nil
}

// matchesPinnedProcess is usable before a client connects. Peer PID is checked
// by windowsRelayHostPipe.matchesPeer after ConnectNamedPipe.
func (host *windowsRelayHostPipe) matchesPinnedProcess() bool {
	if host == nil || host.process == 0 || host.pid == 0 || !windowsRelayProcessAlive(host.process) {
		return false
	}
	pid, err := windows.GetProcessId(host.process)
	return err == nil && pid == host.pid
}

func (host *windowsRelayCommunityHostPipe) close() {
	if host != nil && host.transport != nil {
		host.transport.close()
		host.transport = nil
	}
}

// serve preserves the existing 4096-byte framed, five-second Host transport.
// The future command handler must authenticate the shared C wire contract and
// check live immediately before any durable state change or response.
func (host *windowsRelayCommunityHostPipe) serve(ctx context.Context,
	handle func(context.Context, []byte, func() bool) ([]byte, error)) error {
	return host.serveWithComplete(ctx, handle, nil)
}

func (host *windowsRelayCommunityHostPipe) serveWithComplete(ctx context.Context,
	handle func(context.Context, []byte, func() bool) ([]byte, error), exchangeComplete func()) error {
	if host == nil || host.transport == nil || host.process == nil || handle == nil ||
		host.transport.pid != host.process.serverPID || !host.transport.matchesPinnedProcess() || !host.process.live() {
		return errWindowsRelayCommunityHostPipe
	}
	transport := host.transport
	host.transport = nil // serve owns and closes it, including on cancellation.
	active, cancel := context.WithCancel(ctx)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-active.Done():
				return
			case <-tick.C:
				if reason := host.process.liveReason(); reason != 0 {
					host.lossReason.Store(reason)
					cancel()
					return
				}
			}
		}
	}()
	err := transport.serveWithExchangeComplete(active, func(call context.Context, request []byte, peerLive func() bool) ([]byte, error) {
		live := func() bool { return host.process.live() && peerLive() }
		if !live() {
			return nil, errWindowsRelayCommunityHostPipe
		}
		reply, err := handle(call, request, live)
		if !live() {
			return nil, errWindowsRelayCommunityHostPipe
		}
		return reply, err
	}, nil, exchangeComplete)
	cancel()
	<-watchDone
	return err
}
