package main

import (
	"context"
	"crypto/ed25519"
)

func attachCommonCommunityHostIssuer(handler *relayMailboxHTTPHandler,
	client communityDisclosureHostRuntimeClient, encodedPublic string, qualified bool,
	probes ...*communityDisclosureGuardProbe) error {
	if len(probes) > 1 {
		return errRelayCommonCommunityDenied
	}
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
		var instance string
		if len(probes) == 1 {
			scope, current, runtime, found, ok := probes[0].snapshot()
			if !ok || scope != client.scope || current != head || runtime != client.runtimeID {
				return relayCommunityClientAttestation{}, errRelayCommonCommunityDenied
			}
			instance = found
		}
		result, err := queryCommunityDisclosureHostObserve(ctx, client.scope, client.runtimeID, head,
			digest, nonce, expiresAtMS, client.secret, public, client.clock, client.exchange)
		if err != nil {
			return result, err
		}
		if len(probes) == 1 {
			scope, current, runtime, found, ok := probes[0].snapshot()
			if !ok || scope != client.scope || current != head || runtime != client.runtimeID || found != instance {
				return relayCommunityClientAttestation{}, errRelayCommonCommunityDenied
			}
		}
		return result, nil
	}
	return nil
}
