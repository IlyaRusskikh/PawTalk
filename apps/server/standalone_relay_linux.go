package main

import (
	"context"
	"crypto/tls"
	"log"
	"net"

	"pawtalk/server/internal/relaypolicy"
)

// Only the trusted launch owner selects this entry and supplies its qualified
// policy. The mounted Manager binding alone does not activate a mailbox.
func serveStandaloneLinuxRelay(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	binding relayHostBinding, genesis, roomDir string, policy standaloneRelayPolicy) error {
	return serveStandaloneLinuxRelayListener(ctx, runtime, state, certificate, binding, genesis, roomDir, policy, nil)
}

func serveStandaloneLinuxRelayListener(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	binding relayHostBinding, genesis, roomDir string, policy standaloneRelayPolicy, listener net.Listener) error {
	relay, stopRelay, err := prepareStandaloneLinuxRelay(ctx, runtime.store, binding, genesis, roomDir, policy)
	if err != nil {
		log.Print("DM Relay standalone authority is unavailable.")
	} else {
		defer stopRelay()
	}
	return serveStandaloneRuntimeWithRelayListener(ctx, runtime, state, certificate, relay, listener)
}

func prepareStandaloneLinuxRelay(ctx context.Context, store *membershipStore, binding relayHostBinding, genesis, roomDir string,
	policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	transport, secret, err := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
	if err != nil {
		return nil, nil, err
	}
	defer clear(secret[:])
	if policy.attachments != nil {
		if policy.attachments.files != nil || policy.attachments.openFiles != nil {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.attachments = &standaloneRelayAttachmentPolicy{
			limits: policy.attachments.limits,
			openFiles: func(scope relaypolicy.FriendCodeScope) (relayAttachmentStore, func(), error) {
				lease, err := acquireRelayPayloadLease(roomDir)
				if err != nil {
					return nil, nil, err
				}
				if _, err := lease.openGeneration(scope); err != nil {
					_ = lease.close()
					return nil, nil, err
				}
				return lease, func() { _ = lease.close() }, nil
			},
		}
	}
	return prepareStandaloneRelay(ctx, store, binding, genesis, secret, transport, policy)
}
