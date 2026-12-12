//go:build linux

package main

import (
	"context"
	"database/sql"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

// readRelayCapacityObservation reads exact F and S/C in one SQLite snapshot.
// A missing S row is represented explicitly; the Host decides whether its
// independent journal permits first genesis or requires quarantine.
func readRelayCapacityObservation(ctx context.Context, store *membershipStore,
	scope relaypolicy.FriendCodeScope) (map[string]any, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.db == nil ||
		!validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) {
		return nil, errRelayCapacityNeutral
	}
	transaction, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	defer transaction.Rollback()
	authority := relayAuthorityDatabase{db: store.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	f, err := authority.current(ctx, transaction)
	if err != nil || !f.valid() {
		return nil, errRelayCapacityNeutral
	}
	stored, exists, err := readRelayCapacityProjectionTx(ctx, transaction)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	var s, c any
	if exists {
		projection, err := decodeRelayCapacityProjection(stored.projection)
		if err != nil || relayCapacityString(projection, "relayID") != scope.RelayID ||
			relayCapacityString(projection, "relayGeneration") != scope.GenerationID {
			return nil, errRelayCapacityNeutral
		}
		command, err := decodeRelayCapacityCommand(stored.command)
		if err != nil || command.digest != stored.digest || command.revision != stored.revision {
			return nil, errRelayCapacityNeutral
		}
		s = projection
		c = map[string]any{"commandRevision": strconv.FormatUint(stored.revision, 10),
			"commandDigest": stored.digest, "command": command.record}
	}
	if err := transaction.Commit(); err != nil {
		return nil, errRelayCapacityNeutral
	}
	return map[string]any{"f": map[string]any{"revision": strconv.FormatInt(f.Revision, 10),
		"operation": f.Operation, "digest": f.Digest}, "s": s, "c": c}, nil
}

// observeCurrent sends a read-only exact snapshot to a process-pinned Host.
// The Host must issue one fresh challenge for this runtime/session and check
// its own durable C phase. Before first S, Server has no independently stored
// Host authority ID/epoch; the signed challenge is only a scope tag that Host
// must compare to its current installed identity. This RAM observation cannot
// authorize OPEN or prove that Server state remains frozen after this call.
func (client *relayCapacityNeutralClient) observeCurrent(ctx context.Context, store *membershipStore,
	scope relaypolicy.FriendCodeScope) error {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return errRelayCapacityNeutral
	}
	base := map[string]any{"commandRevision": "0", "commandDigest": relayCapacityZeroDigest,
		"operationID": relayCapacityZeroDigest, "state": "NONE"}
	challengeRequest := map[string]any{"kind": "OBSERVE_CHALLENGE"}
	for key, value := range base {
		challengeRequest[key] = value
	}
	challenge, err := client.exchange(ctx, challengeRequest)
	if err != nil || relayCapacityString(challenge, "kind") != "CHALLENGE" ||
		relayCapacityString(challenge, "sessionNonce") != client.session ||
		relayCapacityString(challenge, "commandRevision") != "0" ||
		relayCapacityString(challenge, "commandDigest") != relayCapacityZeroDigest ||
		relayCapacityString(challenge, "operationID") != relayCapacityZeroDigest ||
		relayCapacityString(challenge, "state") != "NONE" ||
		!relayCapacityHex(relayCapacityString(challenge, "observationNonce"), false) {
		return errRelayCapacityNeutral
	}
	if empty, ok := challenge["command"].(map[string]any); !ok || len(empty) != 0 {
		return errRelayCapacityNeutral
	}
	observedScope, ok := challenge["observationScope"].(map[string]any)
	if !ok || !relayCapacityFields(observedScope, []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"}) ||
		!relayCapacityHex(relayCapacityString(observedScope, "hostAuthorityID"), false) ||
		!relayCapacityHex(relayCapacityString(observedScope, "authorityEpoch"), false) ||
		relayCapacityString(observedScope, "relayID") != scope.RelayID ||
		relayCapacityString(observedScope, "relayGeneration") != scope.GenerationID {
		return errRelayCapacityNeutral
	}
	observation, err := readRelayCapacityObservation(ctx, store, scope)
	if err != nil {
		return err
	}
	if stored, ok := observation["s"].(map[string]any); ok {
		for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"} {
			if stored[field] != observedScope[field] {
				return errRelayCapacityNeutral
			}
		}
	}
	observation["scope"] = observedScope
	request := map[string]any{"kind": "OBSERVE", "observationNonce": challenge["observationNonce"],
		"observation": observation}
	for key, value := range base {
		request[key] = value
	}
	response, err := client.exchangeDomain(ctx, request, relayCapacityNeutralObservationDomain)
	if err != nil || relayCapacityString(response, "kind") != "OBSERVED" ||
		relayCapacityString(response, "sessionNonce") != client.session ||
		relayCapacityString(response, "commandRevision") != "0" ||
		relayCapacityString(response, "commandDigest") != relayCapacityZeroDigest ||
		relayCapacityString(response, "operationID") != relayCapacityZeroDigest ||
		relayCapacityString(response, "state") != "NONE" {
		return errRelayCapacityNeutral
	}
	if empty, ok := response["command"].(map[string]any); !ok || len(empty) != 0 {
		return errRelayCapacityNeutral
	}
	return nil
}
