//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync/atomic"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// A Host PREPARE receipt may be converted to this process-local permit only
// after its exact session MAC and fields have been checked. The ordinary
// Server accepts such a receipt only after an authenticated operator signal.
type relayWindowsCapacitySchemaPermit struct {
	store            *membershipStore
	scope            relaypolicy.FriendCodeScope
	f                relayHostAuthorityHead
	operation        string
	prepared         string
	runtime          string
	hostSession      string
	prepareChallenge string
	ddlDigest        string
	deadline         time.Time
	used             atomic.Bool
	created          atomic.Bool
	confirmed        atomic.Bool
}

// The Windows Host adapter must authenticate this receipt before returning it.
// A successful PREPARE alone never states that SQLite has committed the DDL.
type relayWindowsCapacitySchemaReceipt struct {
	operationID       string
	preparedDigest    string
	runtimeInstanceID string
	hostSessionID     string
	challengeNonce    string
	observationDigest string
	ddlDigest         string
	f                 relayHostAuthorityHead
	state             relayCapacitySchemaState
	deadline          time.Time
}

func relayWindowsCapacitySchemaDDLDigest() string {
	digest := sha256.Sum256([]byte(relayCapacityProjectionSchema))
	return hex.EncodeToString(digest[:])
}

func (permit *relayWindowsCapacitySchemaPermit) validFor(store *membershipStore, now time.Time) bool {
	return permit != nil && permit.store == store && store != nil && permit.f.valid() &&
		validHexID(permit.operation, 64) && permit.operation != relayCapacityZeroDigest &&
		validHexID(permit.prepared, 64) && permit.prepared != relayCapacityZeroDigest &&
		validHexID(permit.runtime, 64) && validHexID(permit.hostSession, 64) &&
		validHexID(permit.prepareChallenge, 64) &&
		permit.ddlDigest == relayWindowsCapacitySchemaDDLDigest() &&
		now.Before(permit.deadline) && permit.deadline.Sub(now) <= 5*time.Second
}

// Preparation starts with F and schema absence from the same SQLite snapshot.
// The callback is the authenticated Host exchange; the ordinary Server calls
// this only after a MAC-verified operator signal, never on startup alone.
func (store *membershipStore) prepareRelayWindowsCapacitySchemaPermit(ctx context.Context,
	scope relaypolicy.FriendCodeScope,
	prepare func(context.Context, relayHostAuthorityHead, relayCapacitySchemaState, string) (relayWindowsCapacitySchemaReceipt, error),
) (*relayWindowsCapacitySchemaPermit, error) {
	if store == nil || prepare == nil {
		return nil, errRelayCapacityProjection
	}
	f, state, err := store.readRelayCapacitySchemaStateWithFullF(ctx, scope)
	if err != nil || state != relayCapacitySchemaAbsent {
		return nil, errRelayCapacityProjection
	}
	ddlDigest := relayWindowsCapacitySchemaDDLDigest()
	receipt, err := prepare(ctx, f, state, ddlDigest)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if receipt.f != f || receipt.state != relayCapacitySchemaAbsent ||
		receipt.ddlDigest != ddlDigest || !validHexID(receipt.observationDigest, 64) ||
		!validHexID(receipt.operationID, 64) || receipt.operationID == relayCapacityZeroDigest ||
		!validHexID(receipt.preparedDigest, 64) || receipt.preparedDigest == relayCapacityZeroDigest ||
		!validHexID(receipt.runtimeInstanceID, 64) || !validHexID(receipt.hostSessionID, 64) ||
		!validHexID(receipt.challengeNonce, 64) ||
		!now.Before(receipt.deadline) || receipt.deadline.Sub(now) > 5*time.Second {
		return nil, errRelayCapacityProjection
	}
	return &relayWindowsCapacitySchemaPermit{store: store, scope: scope, f: f,
		operation: receipt.operationID, prepared: receipt.preparedDigest,
		runtime: receipt.runtimeInstanceID, hostSession: receipt.hostSessionID,
		prepareChallenge: receipt.challengeNonce,
		ddlDigest:        ddlDigest, deadline: receipt.deadline}, nil
}

// Never retry a consumed permit, including after an ambiguous SQLite COMMIT.
// The existing writer checks F and creates the empty table in one transaction.
func (store *membershipStore) consumeRelayWindowsCapacitySchemaPermit(ctx context.Context,
	permit *relayWindowsCapacitySchemaPermit) error {
	if permit == nil || permit.used.Swap(true) || !permit.validFor(store, time.Now()) {
		return errRelayCapacityProjection
	}
	if err := store.createRelayCapacityProjectionTableWithFullF(ctx, permit.scope, permit.f); err != nil {
		// A failed COMMIT can be ambiguous. A fresh read may prove the exact
		// empty schema exists; confirmation still needs a new Host challenge.
		// No second CREATE is attempted with this permit.
		recheckCtx, cancel := context.WithTimeout(context.Background(), time.Until(permit.deadline))
		defer cancel()
		if f, state, readErr := store.readRelayCapacitySchemaStateWithFullF(recheckCtx, permit.scope); readErr == nil &&
			f == permit.f && state == relayCapacitySchemaEmpty {
			permit.created.Store(true)
		}
		return err
	}
	permit.created.Store(true)
	return nil
}

// Confirmation is one-shot. The callback must perform a new authenticated
// Host exchange bound to this exact runtime/transport session and F+EMPTY
// snapshot. It must obtain and consume a fresh schema challenge; the PREPARE
// challenge is not valid for CONFIRM.
// It must never infer confirmation from the earlier PREPARE receipt.
func (store *membershipStore) confirmRelayWindowsCapacitySchemaPermit(ctx context.Context,
	permit *relayWindowsCapacitySchemaPermit, runtime, hostSession string,
	confirm func(context.Context, *relayWindowsCapacitySchemaPermit) error) error {
	if permit == nil || !permit.used.Load() || !permit.created.Load() ||
		!permit.validFor(store, time.Now()) || permit.runtime != runtime || permit.hostSession != hostSession || confirm == nil {
		return errRelayCapacityProjection
	}
	f, state, err := store.readRelayCapacitySchemaStateWithFullF(ctx, permit.scope)
	if err != nil || f != permit.f || state != relayCapacitySchemaEmpty {
		return errRelayCapacityProjection
	}
	if permit.confirmed.Swap(true) {
		return errRelayCapacityProjection
	}
	return confirm(ctx, permit)
}
