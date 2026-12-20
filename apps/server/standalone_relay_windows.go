package main

import (
	"context"
	"crypto/tls"
	"net"
	"path/filepath"

	"golang.org/x/sys/windows"

	"pawtalk/server/internal/relaypolicy"
)

// This entry belongs to the trusted Windows launch owner. No ordinary
// standalone configuration or environment variable selects it.
func serveStandaloneWindowsRelay(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	inherited windows.Handle, binding relayHostBinding, genesis string, policy standaloneRelayPolicy) error {
	return serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, "",
		configuredStandaloneWindowsRelayOwner(inherited, binding, genesis, policy), nil)
}

func serveStandaloneWindowsRelayFromOwner(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	inherited windows.Handle, owner *windows.SID, binding relayHostBinding, genesis string, policy standaloneRelayPolicy,
	listener net.Listener) error {
	return serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, "",
		func(ctx context.Context, store *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
			return prepareStandaloneWindowsRelay(ctx, store, inherited, owner, binding, genesis, policy)
		}, listener)
}

// Only the trusted process launcher supplies the inherited bootstrap handle.
func configuredStandaloneWindowsRelayOwner(inherited windows.Handle, binding relayHostBinding, genesis string,
	policy standaloneRelayPolicy) standaloneRelayOwner {
	return func(ctx context.Context, store *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			return nil, nil, err
		}
		return prepareStandaloneWindowsRelay(ctx, store, inherited, system, binding, genesis, policy)
	}
}

func prepareStandaloneWindowsRelay(ctx context.Context, store *membershipStore, inherited windows.Handle, owner *windows.SID,
	binding relayHostBinding, genesis string, policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	bootstrap, err := readWindowsRelayBootstrap(inherited, owner)
	if err != nil {
		return nil, nil, err
	}
	defer bootstrap.close()
	return prepareStandaloneWindowsRelayBootstrap(ctx, store, owner, binding, genesis, policy, &bootstrap)
}

func prepareStandaloneWindowsRelayBootstrap(ctx context.Context, store *membershipStore, owner *windows.SID,
	binding relayHostBinding, genesis string, policy standaloneRelayPolicy, bootstrap *relayWindowsBootstrap) (*relayMailboxHTTPHandler, func(), error) {
	return prepareStandaloneWindowsRelayPayload(ctx, store, owner, binding, genesis, policy, bootstrap, nil)
}

func prepareStandaloneWindowsRelayPayload(ctx context.Context, store *membershipStore, owner *windows.SID,
	binding relayHostBinding, genesis string, policy standaloneRelayPolicy, bootstrap *relayWindowsBootstrap,
	openBroker func() (*windowsRelayBrokerLease, error),
	transportOverride ...relayWindowsHostTransport) (*relayMailboxHTTPHandler, func(), error) {
	if len(transportOverride) > 1 {
		return nil, nil, errRelayHostObservationDenied
	}
	if policy.embeddedBroker != (openBroker != nil) || policy.openEmbeddedPayload != nil {
		return nil, nil, errRelayHostObservationDenied
	}
	var payload *windowsRelayAttachmentLease
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	if bootstrap.payload != 0 {
		if policy.attachments == nil || policy.attachments.files != nil || policy.attachments.openFiles != nil ||
			!windowsRelayPayloadMatchesScope(bootstrap.payload, binding) {
			return nil, nil, errRelayHostObservationDenied
		}
		var err error
		payload, err = openWindowsRelayAttachmentLease(scope, bootstrap.payload)
		if err != nil {
			return nil, nil, err
		}
		if !policy.embeddedBroker {
			policy.attachments = &standaloneRelayAttachmentPolicy{files: payload, limits: policy.attachments.limits}
		}
	}
	if openBroker != nil {
		if payload == nil {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.openEmbeddedPayload = func(requested relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
			if requested != scope {
				return standaloneRelayEmbeddedPayload{}, errRelayHostObservationDenied
			}
			lease, err := openBroker()
			if err != nil {
				return standaloneRelayEmbeddedPayload{}, err
			}
			return standaloneRelayEmbeddedPayload{brokerDir: lease.path, files: payload, close: lease.close}, nil
		}
	}
	closePayload := func() {
		if payload != nil {
			_ = payload.close()
		}
	}
	var transport relayWindowsHostTransport
	var err error
	borrowed := len(transportOverride) == 1
	if borrowed {
		transport = transportOverride[0]
		// The native capacity session was established through the pinned SCM
		// service handle. LocalService cannot reopen the SYSTEM process handle.
		// The qualified owner's transport borrows this handle only while the
		// managed driver (and its owner) are alive.
		if bootstrap.manager != 0 || transport.host != 0 || transport.service == 0 ||
			transport.name != bootstrap.pipe || transport.owner == nil || owner == nil ||
			!transport.owner.Equals(owner) || !transport.alive() {
			closePayload()
			return nil, nil, errRelayHostObservationDenied
		}
	} else {
		transport, err = relayWindowsTransportForProcess(bootstrap.pipe, bootstrap.manager, owner)
		if err != nil {
			closePayload()
			return nil, nil, err
		}
	}
	relay, stopSessions, err := prepareStandaloneRelay(ctx, store, binding, genesis, bootstrap.secret, transport, policy)
	if err != nil {
		if !borrowed {
			windows.CloseHandle(transport.host)
		}
		closePayload()
		return nil, nil, err
	}
	return relay, func() {
		stopSessions()
		closePayload()
		if !borrowed {
			windows.CloseHandle(transport.host)
		}
	}, nil
}

func windowsRelayPayloadMatchesScope(payload windows.Handle, binding relayHostBinding) bool {
	var resolved [32768]uint16
	n, err := windows.GetFinalPathNameByHandle(payload, &resolved[0], uint32(len(resolved)), 0)
	if err != nil || n == 0 || n >= uint32(len(resolved)) {
		return false
	}
	// Check the directory represented by the inherited object, without using
	// its name to resolve or reopen anything.
	return filepath.Base(windows.UTF16ToString(resolved[:n])) == "relay-payload-"+binding.RelayID+"-"+binding.Generation
}
