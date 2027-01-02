package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"os"
	"time"
)

const friendDecisionIssuerPublicEnv = "PAWTALK_RELAY_DECISION_ISSUER_PUBLIC"

func configuredFriendDecisionIssuer() (ed25519.PublicKey, bool, error) {
	raw, present := os.LookupEnv(friendDecisionIssuerPublicEnv)
	if !present {
		return nil, false, nil
	}
	key, err := decodeFixed(raw, ed25519.PublicKeySize)
	if err != nil {
		return nil, true, errFriendDecisionHostClient
	}
	return ed25519.PublicKey(key), true, nil
}

func friendDecisionInstalledScope(ctx context.Context, db *sql.DB,
	binding relayHostBinding) (relayCommunityAuthorityScope, error) {
	var denied relayCommunityAuthorityScope
	if ctx.Err() != nil || db == nil || !binding.valid() {
		return denied, errFriendDecisionHostClient
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	defer tx.Rollback()
	var serverID string
	var schema int
	projectionStore := &membershipStore{}
	if tx.QueryRowContext(ctx, `SELECT server_id FROM main.server_state WHERE id=1`).Scan(&serverID) != nil ||
		tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&schema) != nil {
		return denied, errFriendDecisionHostClient
	}
	if schema == protectedStandaloneSchemaVersion {
		if tx.QueryRowContext(ctx, `SELECT json_extract(receipt,'$.binding')
			FROM main.protected_standalone_bootstrap WHERE id=1`).Scan(&projectionStore.protectedBinding) != nil ||
			!validHexID(projectionStore.protectedBinding, 64) {
			return denied, errFriendDecisionHostClient
		}
	}
	cutover, err := projectionStore.readProtectedRelayCutover(ctx, tx, schema, serverID)
	if err != nil {
		return denied, errFriendDecisionHostClient
	}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: serverID,
		CutoverDigest: cutover, RelayID: binding.RelayID, GenerationID: binding.Generation}
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil || tx.Commit() != nil {
		return denied, errFriendDecisionHostClient
	}
	return scope, nil
}

func attachFriendDecisionHostIssuer(handler *relayMailboxHTTPHandler, binding relayHostBinding,
	scope relayCommunityAuthorityScope, secret [32]byte, public ed25519.PublicKey,
	clock func() time.Time, exchange exchangeCommunityDisclosureHost) error {
	if handler == nil || handler.mailbox.gate == nil ||
		(handler.mailbox.gate.authority.protocol != 5 && handler.mailbox.gate.authority.protocol != 6 &&
			handler.mailbox.gate.authority.protocol != 7 && handler.mailbox.gate.authority.protocol != 8) ||
		!binding.valid() || !scope.valid() || scope.Project != binding.Project ||
		scope.RelayID != binding.RelayID || scope.GenerationID != binding.Generation ||
		handler.mailbox.gate.project != binding.Project || secret == [32]byte{} ||
		len(public) != ed25519.PublicKeySize || clock == nil || exchange == nil {
		return errFriendDecisionHostClient
	}
	handler.mailbox.friendDecisionHostScope = scope
	handler.mailbox.friendDecisionHostKey = append(ed25519.PublicKey(nil), public...)
	handler.mailbox.friendDecisionHostObserve = func(ctx context.Context, head relayHostAuthorityHead,
		requesterID, requestID, digest, nonce string) (relayFriendDecisionHostAttestation, error) {
		return queryFriendDecisionHostObserveProtocol(ctx, binding, scope, head, requesterID, requestID,
			digest, nonce, secret, public, clock, exchange, handler.mailbox.gate.authority.protocol)
	}
	if handler.mailbox.gate.authority.protocol == 7 || handler.mailbox.gate.authority.protocol == 8 {
		handler.mailbox.friendDecisionV7LeaseQuery = func(ctx context.Context, head relayHostAuthorityHead,
			requesterID, requestID, digest string, genesis json.RawMessage,
			holderID, bearer, nonce string) (relayFriendDecisionV7HolderLease, error) {
			return queryFriendDecisionV7HolderLeaseHost(ctx, binding, scope, head,
				requesterID, requestID, digest, genesis, holderID, bearer, nonce,
				secret, public, clock, exchange)
		}
	}
	if handler.mailbox.gate.authority.protocol == 8 {
		handler.mailbox.friendDecisionV7BrokerExchange = func(ctx context.Context, wire []byte) ([]byte, error) {
			return exchange(ctx, wire)
		}
		handler.mailbox.friendEventFenceHostExchange = func(ctx context.Context, wire []byte) ([]byte, error) {
			return exchange(ctx, wire)
		}
	}
	return nil
}
