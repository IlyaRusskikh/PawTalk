//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync/atomic"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// A schema permit can create one empty table in this process only. It has no
// capacity policy, broker budget, OPEN command or mailbox authority.
type relayCapacitySchemaPermit struct {
	store     *membershipStore
	scope     relaypolicy.FriendCodeScope
	f         relayHostAuthorityHead
	operation string
	prepared  string
	runtime   string
	session   string
	deadline  time.Time
	used      atomic.Bool
	created   atomic.Bool
}

func relayCapacitySchemaDDLDigest() string {
	digest := sha256.Sum256([]byte(relayCapacityProjectionSchema))
	return hex.EncodeToString(digest[:])
}

func (client *relayCapacityNeutralClient) exchangeSchema(ctx context.Context, kind string,
	f relayHostAuthorityHead, operation, prepared string) (map[string]any, error) {
	if client == nil || !f.valid() || !relayCapacityHex(operation, false) ||
		!relayCapacityHex(prepared, true) ||
		(kind != "SCHEMA_PREPARE" && kind != "SCHEMA_CONFIRM") {
		return nil, errRelayCapacityNeutral
	}
	state := "ABSENT"
	expectedKind := "SCHEMA_PREPARED"
	if kind == "SCHEMA_CONFIRM" {
		state, expectedKind = "EMPTY", "SCHEMA_CONFIRMED"
		if prepared == relayCapacityZeroDigest {
			return nil, errRelayCapacityNeutral
		}
	} else if prepared != relayCapacityZeroDigest {
		return nil, errRelayCapacityNeutral
	}
	request := map[string]any{
		"kind": kind, "operationID": operation, "state": state,
		"fRevision": strconv.FormatInt(f.Revision, 10), "fOperation": f.Operation,
		"fDigest": f.Digest, "ddlDigest": relayCapacitySchemaDDLDigest(),
		"preparedDigest": prepared,
	}
	response, err := client.exchangeDomain(ctx, request, relayCapacityNeutralSchemaDomain)
	if err != nil || relayCapacityString(response, "kind") != expectedKind ||
		!relayCapacityHex(relayCapacityString(response, "recordDigest"), false) {
		return nil, errRelayCapacityNeutral
	}
	for _, field := range []string{"operationID", "state", "fRevision", "fOperation",
		"fDigest", "ddlDigest", "preparedDigest", "sessionNonce"} {
		if response[field] != request[field] {
			return nil, errRelayCapacityNeutral
		}
	}
	return response, nil
}

// prepareSchema consumes a fresh Host intent only after a same-snapshot read
// of the exact current F and absence of the table. The Host independently
// retains the first-intent high-water; an ambiguous response is not retried.
func (client *relayCapacityNeutralClient) prepareSchema(ctx context.Context,
	store *membershipStore, scope relaypolicy.FriendCodeScope) (*relayCapacitySchemaPermit, error) {
	if client == nil || store == nil {
		return nil, errRelayCapacityNeutral
	}
	f, state, err := store.readRelayCapacitySchemaStateWithFullF(ctx, scope)
	if err != nil || state != relayCapacitySchemaAbsent {
		return nil, errRelayCapacityNeutral
	}
	operation, err := randomHex(32)
	if err != nil {
		return nil, errRelayCapacityNeutral
	}
	response, err := client.exchangeSchema(ctx, "SCHEMA_PREPARE", f, operation, relayCapacityZeroDigest)
	if err != nil {
		return nil, err
	}
	return &relayCapacitySchemaPermit{store: store, scope: scope, f: f, operation: operation,
		prepared: relayCapacityString(response, "recordDigest"), runtime: client.runtime,
		session: client.session, deadline: time.Now().Add(relayCapacityNeutralCallLimit)}, nil
}

// consumeSchemaPermit does not retry after any error. The writer transaction
// checks F again and CREATE fails if any table already occupies that name.
func (store *membershipStore) consumeSchemaPermit(ctx context.Context,
	permit *relayCapacitySchemaPermit) error {
	if permit == nil || permit.store != store || permit.used.Swap(true) || !time.Now().Before(permit.deadline) ||
		!relayCapacityHex(permit.prepared, false) || !relayCapacityHex(permit.operation, false) {
		return errRelayCapacityProjection
	}
	if err := store.createRelayCapacityProjectionTableWithFullF(ctx, permit.scope, permit.f); err != nil {
		return err
	}
	permit.created.Store(true)
	return nil
}

func (client *relayCapacityNeutralClient) confirmSchema(ctx context.Context,
	store *membershipStore, permit *relayCapacitySchemaPermit) error {
	if client == nil || store == nil || permit == nil || permit.store != store || !permit.created.Load() ||
		client.runtime != permit.runtime || client.session != permit.session ||
		!time.Now().Before(permit.deadline) {
		return errRelayCapacityNeutral
	}
	f, state, err := store.readRelayCapacitySchemaStateWithFullF(ctx, permit.scope)
	if err != nil || f != permit.f || state != relayCapacitySchemaEmpty {
		return errRelayCapacityNeutral
	}
	_, err = client.exchangeSchema(ctx, "SCHEMA_CONFIRM", f, permit.operation, permit.prepared)
	return err
}

// ensureInitialSchema is used only after the installed Host has pinned this
// Server process. A missing table is not treated as virgin: the independent
// Host journal must grant one exact first intent before the writer may create
// the empty table. Existing tables are left untouched for normal observation.
func (client *relayCapacityNeutralClient) ensureInitialSchema(ctx context.Context,
	store *membershipStore, scope relaypolicy.FriendCodeScope) error {
	_, state, err := store.readRelayCapacitySchemaStateWithFullF(ctx, scope)
	if err != nil || state != relayCapacitySchemaAbsent {
		return err
	}
	permit, err := client.prepareSchema(ctx, store, scope)
	if err != nil {
		return err
	}
	if err := store.consumeSchemaPermit(ctx, permit); err != nil {
		return err
	}
	return client.confirmSchema(ctx, store, permit)
}
