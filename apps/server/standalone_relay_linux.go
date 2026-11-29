package main

import (
	"context"
	"crypto/tls"
	"log"
	"net"
)

// Only the trusted launch owner selects this entry and supplies its qualified
// policy. The mounted Manager binding alone does not activate a mailbox.
func serveStandaloneLinuxRelay(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	binding relayHostBinding, genesis string, policy standaloneRelayPolicy) error {
	return serveStandaloneLinuxRelayListener(ctx, runtime, state, certificate, binding, genesis, policy, nil)
}

func serveStandaloneLinuxRelayListener(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	binding relayHostBinding, genesis string, policy standaloneRelayPolicy, listener net.Listener) error {
	relay, stopRelay, err := prepareStandaloneLinuxRelay(ctx, runtime.store, binding, genesis, policy)
	if err != nil {
		log.Print("DM Relay standalone authority is unavailable.")
	} else {
		defer stopRelay()
	}
	return serveStandaloneRuntimeWithRelayListener(ctx, runtime, state, certificate, relay, listener)
}

func prepareStandaloneLinuxRelay(ctx context.Context, store *membershipStore, binding relayHostBinding, genesis string,
	policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	transport, secret, err := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
	if err != nil {
		return nil, nil, err
	}
	defer clear(secret[:])
	return prepareStandaloneRelay(ctx, store, binding, genesis, secret, transport, policy)
}
