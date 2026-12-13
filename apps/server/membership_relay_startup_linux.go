package main

import (
	"context"
	"time"
)

const relayComposeAuthorityDirectory = "/run/pawtalk/relay-authority"

func verifyConfiguredStandaloneRelayAuthority(ctx context.Context, store *membershipStore, binding relayHostBinding) error {
	transport, secret, err := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
	if err != nil {
		return err
	}
	return verifyStandaloneRelayAuthorityDiagnosticV3(ctx, store, binding, secret, time.Now,
		transport.exchangeDenyPolicy, transport.observe)
}
