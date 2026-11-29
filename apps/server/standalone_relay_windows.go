package main

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"time"

	"pawtalk/server/internal/relaypolicy"

	"golang.org/x/sys/windows"
)

// A verified launcher supplies the operator's qualified policies and broker.
// The launch credential proves host authority and does not grant mailbox use.
type windowsStandaloneRelayPolicy struct {
	sessions      relaySessionLimits
	authorize     authorizeRelaySession
	directRoute   authorizeRelayDirectRoute
	broker        relayDeviceBroker
	queue         relaypolicy.FriendRequestQueueLimits
	maxTTL        time.Duration
	maxInFlight   int
	friendRequest *relayFriendRequestPolicy
	signalPreKeys *relaySignalPreKeyPolicy
}

// This entry belongs to the trusted Windows launch owner. No ordinary
// standalone configuration or environment variable selects it.
func serveStandaloneWindowsRelay(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	inherited windows.Handle, binding relayHostBinding, genesis string, policy windowsStandaloneRelayPolicy) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return serveStandaloneRuntime(ctx, runtime, state, certificate)
	}
	return serveStandaloneWindowsRelayFromOwner(ctx, runtime, state, certificate, inherited, system, binding, genesis, policy, nil)
}

func serveStandaloneWindowsRelayFromOwner(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	inherited windows.Handle, owner *windows.SID, binding relayHostBinding, genesis string, policy windowsStandaloneRelayPolicy,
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
	binding relayHostBinding, genesis string, policy windowsStandaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	bootstrap, err := readWindowsRelayBootstrap(inherited, owner)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(bootstrap.manager)
	defer clear(bootstrap.secret[:])
	if policy.broker == nil || policy.directRoute == nil || policy.maxTTL <= 0 || policy.maxInFlight <= 0 ||
		policy.queue.MaxEnvelopeBytes <= 0 || policy.queue.MaxReservedBytes <= 0 || policy.queue.MaxReservations <= 0 {
		return nil, nil, errRelayHostObservationDenied
	}
	sessions, err := newManagedRelaySessionRuntime(store, binding, policy.sessions, time.Now, policy.authorize)
	if err != nil {
		return nil, nil, err
	}
	transport, err := relayWindowsTransportForProcess(bootstrap.pipe, bootstrap.manager, owner)
	if err != nil {
		sessions.stop()
		return nil, nil, err
	}
	closeRelay := func() {
		sessions.stop()
		windows.CloseHandle(transport.host)
	}
	if err := verifyOrInitializeRelayStartup(ctx, store, binding, genesis, bootstrap.secret,
		time.Now, transport.observe, transport.genesis); err != nil {
		closeRelay()
		return nil, nil, err
	}
	gate := &relayAuthorityGate{
		authority: startupRelayAuthority(store, binding), runtime: sessions, project: binding.Project,
		secret: bootstrap.secret, clock: time.Now, observe: transport.observe, transition: transport.transition,
	}
	mailbox := relayDeviceMailbox{
		gate: gate, broker: policy.broker, limits: policy.queue, maxTTL: policy.maxTTL, authorize: policy.directRoute,
		friendRequests: policy.friendRequest, signalPreKeys: policy.signalPreKeys,
	}
	return newRelayMailboxHTTPHandler(mailbox, policy.maxInFlight).(*relayMailboxHTTPHandler), closeRelay, nil
}
