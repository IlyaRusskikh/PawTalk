package main

import (
	"context"
	"time"
)

const relayComposeAuthorityDirectory = "/run/pawtalk/relay-authority"

func verifyConfiguredStandaloneRelayAuthority(ctx context.Context, store *membershipStore, binding relayHostBinding, operation string) error {
	transport, secret, err := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
	if err != nil {
		return err
	}
	return verifyOrInitializeRelayStartup(ctx, store, binding, operation, secret, time.Now, transport.observe, transport.genesis)
}
