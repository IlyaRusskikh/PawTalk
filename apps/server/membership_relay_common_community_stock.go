package main

import (
	"context"
	"crypto/ed25519"
)

// Production activation requires installed Windows/Linux Host issuer, Client
// pinning and rollback qualification on the exact candidate bytes.
const relayStockCommonCommunityNativeQualified = false

func attachCommonCommunityHostIssuer(handler *relayMailboxHTTPHandler,
	client communityDisclosureHostRuntimeClient, encodedPublic string, qualified bool) error {
	if !qualified || encodedPublic == "" {
		return nil
	}
	if handler == nil || handler.mailbox.gate == nil || client.exchange == nil ||
		client.secret == [32]byte{} || client.scope.Project != handler.mailbox.gate.project ||
		client.scope.RelayID != handler.mailbox.gate.authority.scope.RelayID ||
		client.scope.GenerationID != handler.mailbox.gate.authority.scope.GenerationID {
		return errRelayCommonCommunityDenied
	}
	key, err := decodeFixed(encodedPublic, ed25519.PublicKeySize)
	if err != nil {
		return errRelayCommonCommunityDenied
	}
	public := ed25519.PublicKey(key)
	handler.mailbox.commonCommunityHostKey = public
	handler.mailbox.commonCommunityHostObserve = func(ctx context.Context, head relayCommunityAuthorityHead,
		digest, nonce string, expiresAtMS int64) (relayCommunityClientAttestation, error) {
		return queryCommunityDisclosureHostObserve(ctx, client.scope, client.runtimeID, head,
			digest, nonce, expiresAtMS, client.secret, public, client.clock, client.exchange)
	}
	return nil
}
