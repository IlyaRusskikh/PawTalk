package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayOperatorLifetimePath    = "/api/v3/relay/operator/policy/grant-lifetime"
	relayOperatorLifetimeSetPath = relayOperatorLifetimePath + "/set"
	relayOperatorLifetimeTable   = "relay_grant_lifetime_policy"
	relayOperatorLifetimeScopes  = relaypolicy.RelayOperatorView | relaypolicy.RelayOperatorPolicyManage
)

type relayGrantLifetimePolicy struct {
	Head           relayHostAuthorityHead `json:"head"`
	HostMaxMS      int64                  `json:"hostMaxGrantLifetimeMs"`
	ConfiguredMS   int64                  `json:"configuredMaxGrantLifetimeMs"`
	EffectiveMaxMS int64                  `json:"effectiveMaxGrantLifetimeMs"`
}

func (gate *relayAuthorityGate) grantLifetimePolicy(ctx context.Context, tx *sql.Tx) (relayGrantLifetimePolicy, error) {
	if gate.operatorAccess == nil {
		return relayGrantLifetimePolicy{}, errRelayOperatorDenied
	}
	host := gate.operatorAccess.Grants.MaxLifetime.Milliseconds()
	if host <= 0 || host > relayHostSafeInteger {
		return relayGrantLifetimePolicy{}, errRelayOperatorDenied
	}
	policy := relayGrantLifetimePolicy{HostMaxMS: host, EffectiveMaxMS: host}
	present, err := relayResetTableExists(ctx, tx, relayOperatorLifetimeTable)
	if err != nil || !present {
		return policy, err
	}
	scope := gate.authority.scope
	err = tx.QueryRowContext(ctx, `SELECT max_lifetime_ms FROM main.relay_grant_lifetime_policy WHERE relay_id=? AND generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&policy.ConfiguredMS)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return relayGrantLifetimePolicy{}, err
	}
	if policy.ConfiguredMS < 0 || policy.ConfiguredMS > relayHostSafeInteger {
		return relayGrantLifetimePolicy{}, errRelayServerAuthorityMismatch
	}
	if policy.ConfiguredMS != 0 {
		policy.EffectiveMaxMS = min(host, policy.ConfiguredMS)
	}
	return policy, nil
}

func (handler *protectedRelayOperatorHTTP) lifetimePolicy(r *http.Request) (relayGrantLifetimePolicy, error) {
	gate := handler.gate
	held, observation, release, err := gate.holdOperatorLifetime(r.Context())
	if err != nil {
		return relayGrantLifetimePolicy{}, err
	}
	defer release()
	var result relayGrantLifetimePolicy
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if _, _, err := gate.RequireRelayOperator(ctx, tx, memberBearer(r), relayOperatorLifetimeScopes); err != nil {
			return err
		}
		var err error
		result, err = gate.grantLifetimePolicy(ctx, tx)
		result.Head = observation.head
		return err
	})
	return result, err
}

type relayOperatorLifetimeIntent struct {
	serverID  string
	actor     relaypolicy.RelayOperatorBinding
	head      relayHostAuthorityHead
	operation string
	maximumMS int64
	untilMS   int64
	signature string
}

func (intent relayOperatorLifetimeIntent) frame() ([]byte, error) {
	actor := intent.actor
	if !validHexID(intent.serverID, 32) || !intent.head.valid() || intent.operation == intent.head.Operation ||
		intent.maximumMS < 0 || intent.maximumMS > relayHostSafeInteger || intent.untilMS <= 0 || intent.untilMS > relayHostSafeInteger {
		return nil, errRelayOperatorDenied
	}
	for _, value := range []string{actor.CutoverDigest, actor.Room.RelayID, actor.Room.GenerationID, actor.OriginalProfileID,
		actor.EffectiveProfileID, actor.DeviceID, intent.operation} {
		if !validHexID(value, 64) {
			return nil, errRelayOperatorDenied
		}
	}
	return signatureFrame("pawtalk-protected-relay-grant-lifetime-policy-v1", intent.serverID, actor.CutoverDigest,
		actor.Room.RelayID, actor.Room.GenerationID, actor.OriginalProfileID, actor.EffectiveProfileID, actor.DeviceID,
		intent.head.Operation, intent.head.Digest, strconv.FormatInt(intent.head.Revision, 10), intent.operation,
		strconv.FormatInt(intent.maximumMS, 10), strconv.FormatInt(intent.untilMS, 10))
}

func (handler *protectedRelayOperatorHTTP) setLifetimePolicy(r *http.Request) (relayHostAuthorityHead, error) {
	var intent relayOperatorLifetimeIntent
	var maximumMS *int64
	actor := &intent.actor
	if err := decodeRelayEnrollmentObject(r.Body, map[string]any{
		"serverId": &intent.serverID, "cutoverDigest": &actor.CutoverDigest, "relayId": &actor.Room.RelayID,
		"generationId": &actor.Room.GenerationID, "originalProfileId": &actor.OriginalProfileID, "effectiveProfileId": &actor.EffectiveProfileID,
		"deviceId": &actor.DeviceID, "headOperation": &intent.head.Operation, "headDigest": &intent.head.Digest,
		"headRevision": &intent.head.Revision, "operationId": &intent.operation, "maxGrantLifetimeMs": &maximumMS,
		"validUntilMs": &intent.untilMS, "signature": &intent.signature,
	}); err != nil {
		return relayHostAuthorityHead{}, err
	}
	if maximumMS == nil {
		return relayHostAuthorityHead{}, memberError(http.StatusBadRequest, "INVALID_JSON")
	}
	intent.maximumMS = *maximumMS
	frame, err := intent.frame()
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	signature, err := decodeFixed(intent.signature, ed25519.SignatureSize)
	if err != nil {
		return relayHostAuthorityHead{}, errRelayOperatorDenied
	}
	gate, bearer := handler.gate, memberBearer(r)
	authorize := func(ctx context.Context, tx *sql.Tx) error {
		current, _, err := gate.RequireRelayOperator(ctx, tx, bearer, relayOperatorLifetimeScopes)
		now := gate.clock().UnixMilli()
		if err != nil || current != *actor || intent.serverID != handler.community.serverID ||
			intent.untilMS <= now || intent.untilMS-now > relayOperatorIntentTTL.Milliseconds() {
			return errRelayOperatorDenied
		}
		serverID, key, err := protectedSigner(ctx, tx, actor.DeviceID)
		if err != nil || serverID != intent.serverID || !ed25519.Verify(key, frame, signature) {
			return errRelayOperatorDenied
		}
		return nil
	}
	if err := gate.authorityTransaction(r.Context(), authorize); err != nil {
		return relayHostAuthorityHead{}, err
	}
	held, observation, release, err := gate.holdOperatorLifetime(r.Context())
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	defer release()
	if observation.head != intent.head {
		return relayHostAuthorityHead{}, memberError(http.StatusConflict, "RELAY_OPERATOR_HEAD_CHANGED")
	}
	return gate.changeObserved(held, observation, intent.operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := authorize(ctx, tx); err != nil {
			return err
		}
		return gate.writeGrantLifetimePolicy(ctx, tx, intent.maximumMS)
	})
}

func (gate *relayAuthorityGate) holdOperatorLifetime(ctx context.Context) (context.Context, verifiedRelayHostObservation, func(), error) {
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return nil, verifiedRelayHostObservation{}, nil, errRelayHostObservationDenied
	}
	return gate.holdCurrentFenced(ctx, fence.Unlock)
}

func (gate *relayAuthorityGate) writeGrantLifetimePolicy(ctx context.Context, tx *sql.Tx, maximumMS int64) error {
	policy, err := gate.grantLifetimePolicy(ctx, tx)
	if err != nil {
		return err
	}
	if maximumMS > policy.HostMaxMS || maximumMS < 0 {
		return memberError(http.StatusBadRequest, "RELAY_GRANT_LIFETIME_INVALID")
	}
	if maximumMS == policy.ConfiguredMS {
		return memberError(http.StatusConflict, "RELAY_OPERATOR_HEAD_CHANGED")
	}
	if err := verifyRelayWriteBoundary(ctx, tx, []string{relayOperatorLifetimeTable, "relay_server_authority"}, true); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_grant_lifetime_policy (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, max_lifetime_ms INTEGER NOT NULL CHECK(max_lifetime_ms>=0),
		PRIMARY KEY(relay_id,generation_id)
	) STRICT, WITHOUT ROWID`); err != nil {
		return err
	}
	scope := gate.authority.scope
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_grant_lifetime_policy(relay_id,generation_id,max_lifetime_ms) VALUES(?,?,?)
		ON CONFLICT(relay_id,generation_id) DO UPDATE SET max_lifetime_ms=excluded.max_lifetime_ms`, scope.RelayID, scope.GenerationID, maximumMS)
	return err
}
