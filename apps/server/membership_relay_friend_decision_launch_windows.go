//go:build windows

package main

import (
	"context"
	"crypto/ed25519"
	"time"
)

// Only the pinned native Host session may supply this public key. An absent
// key leaves decision observation closed without affecting ordinary Relay.
func attachWindowsFriendDecisionHostIssuer(ctx context.Context, handler *relayMailboxHTTPHandler,
	store *membershipStore, session *relayWindowsOrdinaryAuthoritySession) error {
	if ctx == nil || ctx.Err() != nil || handler == nil || store == nil || store.db == nil ||
		session == nil || !session.native || session.client == nil ||
		!session.client.discovery.current() || session.secret == [32]byte{} ||
		!session.binding.valid() || session.friendDecisionIssuerPublicKey == "" {
		return errFriendDecisionHostClient
	}
	public, err := decodeFixed(session.friendDecisionIssuerPublicKey, ed25519.PublicKeySize)
	if err != nil {
		return errFriendDecisionHostClient
	}
	scope, err := friendDecisionInstalledScope(ctx, store.db, session.binding)
	if err != nil {
		return err
	}
	return attachFriendDecisionHostIssuer(handler, session.binding, scope, session.secret,
		ed25519.PublicKey(public), time.Now, session.client.exchangeFrame)
}
