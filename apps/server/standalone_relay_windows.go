package main

import (
	"context"
	"crypto/tls"
	"log"
	"net"

	"golang.org/x/sys/windows"
)

// This entry belongs to the trusted Windows launch owner. No ordinary
// standalone configuration or environment variable selects it.
func serveStandaloneWindowsRelay(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	inherited windows.Handle, binding relayHostBinding, genesis string, policy standaloneRelayPolicy) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return serveStandaloneRuntime(ctx, runtime, state, certificate)
	}
	return serveStandaloneWindowsRelayFromOwner(ctx, runtime, state, certificate, inherited, system, binding, genesis, policy, nil)
}

func serveStandaloneWindowsRelayFromOwner(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	inherited windows.Handle, owner *windows.SID, binding relayHostBinding, genesis string, policy standaloneRelayPolicy,
	listener net.Listener) error {
	relay, closeRelay, err := prepareStandaloneWindowsRelay(ctx, runtime.store, inherited, owner, binding, genesis, policy)
	if err != nil {
		log.Print("DM Relay standalone authority is unavailable.")
	} else {
		defer closeRelay()
	}
	return serveStandaloneRuntimeWithRelayListener(ctx, runtime, state, certificate, relay, listener)
}

func prepareStandaloneWindowsRelay(ctx context.Context, store *membershipStore, inherited windows.Handle, owner *windows.SID,
	binding relayHostBinding, genesis string, policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	bootstrap, err := readWindowsRelayBootstrap(inherited, owner)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(bootstrap.manager)
	defer clear(bootstrap.secret[:])
	transport, err := relayWindowsTransportForProcess(bootstrap.pipe, bootstrap.manager, owner)
	if err != nil {
		return nil, nil, err
	}
	relay, stopSessions, err := prepareStandaloneRelay(ctx, store, binding, genesis, bootstrap.secret, transport, policy)
	if err != nil {
		windows.CloseHandle(transport.host)
		return nil, nil, err
	}
	return relay, func() {
		stopSessions()
		windows.CloseHandle(transport.host)
	}, nil
}
