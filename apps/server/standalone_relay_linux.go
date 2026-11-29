package main

import (
	"context"
	"crypto/tls"
	"net"

	"pawtalk/server/internal/relaypolicy"
)

// Only the trusted launch owner selects this entry and supplies its qualified
// policy. The mounted Manager binding alone does not activate a mailbox.
func serveStandaloneLinuxRelay(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	roomDir string, policy standaloneRelayPolicy) error {
	return serveStandaloneLinuxRelayListener(ctx, runtime, state, certificate, roomDir, policy, nil)
}

func serveStandaloneLinuxRelayListener(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	roomDir string, policy standaloneRelayPolicy, listener net.Listener) error {
	return serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, roomDir, configuredStandaloneLinuxRelayOwner(policy), listener)
}

// Manager's canonical runtime binding identifies the private authority mount.
// A compiled launch owner still supplies the qualified policy and broker.
func configuredStandaloneLinuxRelayOwner(policy standaloneRelayPolicy) standaloneRelayOwner {
	return func(ctx context.Context, store *membershipStore, dir string) (*relayMailboxHTTPHandler, func(), error) {
		binding, operation, present, err := configuredStandaloneRelayIdentity()
		if err != nil || !present {
			return nil, nil, errRelayHostObservationDenied
		}
		return prepareStandaloneLinuxRelay(ctx, store, binding, operation, dir, policy)
	}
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
