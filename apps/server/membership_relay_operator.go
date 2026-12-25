package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"sync/atomic"
	"time"

	"pawtalk/server/internal/access"
	"pawtalk/server/internal/relaypolicy"
)

var errRelayOperatorDenied = errors.New("Relay operator authority unavailable")

type relayOperatorDenialLimiter struct {
	at [11]atomic.Int64
}

// The HTTP response remains uniform. The host log records only a bounded
// validation stage, without a bearer, device, profile, grant or policy head.
// Limit each stage to one line per minute so invalid callers cannot flood it.
func (gate *relayAuthorityGate) noteOperatorDenial(stage int) {
	if gate == nil || gate.operatorDenials == nil || stage < 1 || stage >= len(gate.operatorDenials.at) {
		return
	}
	now := time.Now().UnixMilli()
	last := &gate.operatorDenials.at[stage]
	for {
		previous := last.Load()
		if now-previous < 60_000 {
			return
		}
		if last.CompareAndSwap(previous, now) {
			log.Printf("DM Relay operator access refused stage=%d", stage)
			return
		}
	}
}

func (s *membershipStore) currentRelayOperatorCutover(ctx context.Context, tx *sql.Tx) (string, error) {
	if s == nil || tx == nil || !validHexID(s.protectedBinding, 64) {
		return "", errRelayOperatorDenied
	}
	var schema int
	var serverID string
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return "", err
	}
	if err := tx.QueryRowContext(ctx, "SELECT server_id FROM main.server_state WHERE id=1").Scan(&serverID); err != nil {
		return "", err
	}
	return s.readProtectedRelayCutover(ctx, tx, schema, serverID)
}

func relayOperatorBindingForMember(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, cutover string,
	member memberAccess, principal access.Principal) (relaypolicy.RelayOperatorBinding, error) {
	if !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) || !validHexID(cutover, 64) ||
		!validHexID(member.ProfileID, 64) || !validHexID(member.EffectiveProfileID, 64) || !validHexID(member.DeviceID, 64) ||
		principal.ProfileID != member.EffectiveProfileID || principal.DeviceID != member.DeviceID {
		return relaypolicy.RelayOperatorBinding{}, errRelayOperatorDenied
	}
	// Devices enrolled directly in policy may have no independent imported or
	// invite admission row. After linking, their policy device row names the
	// effective profile. Read the original from the same verified signed head.
	var origin string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(json_extract(snapshot,'$.ProfileDeviceOrigins."' || ? || '"'),'')
		FROM main.protected_policy WHERE id=1`, principal.DeviceID).Scan(&origin); err != nil {
		return relaypolicy.RelayOperatorBinding{}, err
	}
	if origin == "" {
		origin = member.ProfileID
	} else if !validHexID(origin, 64) || (origin != member.ProfileID && member.ProfileID != principal.ProfileID) {
		return relaypolicy.RelayOperatorBinding{}, errRelayOperatorDenied
	}
	return relaypolicy.RelayOperatorBinding{Room: scope, CutoverDigest: cutover, OriginalProfileID: origin,
		EffectiveProfileID: principal.ProfileID, DeviceID: principal.DeviceID}, nil
}

// relayOperatorBinding resolves a Host-selected exact current protected device
// on the same writer snapshot as assignment. The caller verifies Host scope.
func (s *membershipStore) relayOperatorBinding(ctx context.Context, tx *sql.Tx,
	scope relaypolicy.FriendCodeScope, deviceID string) (relaypolicy.RelayOperatorBinding, error) {
	if !validHexID(deviceID, 64) {
		return relaypolicy.RelayOperatorBinding{}, errRelayOperatorDenied
	}
	cutover, err := s.currentRelayOperatorCutover(ctx, tx)
	if err != nil {
		return relaypolicy.RelayOperatorBinding{}, err
	}
	member, _, err := s.resolveRuntimeDevice(ctx, tx, deviceID)
	if err != nil {
		return relaypolicy.RelayOperatorBinding{}, err
	}
	principal, err := verifiedProtectedPrincipal(ctx, tx, member, true)
	if err != nil {
		return relaypolicy.RelayOperatorBinding{}, err
	}
	return relayOperatorBindingForMember(ctx, tx, scope, cutover, member, principal)
}

// RequireRelayOperator resolves a live API 3 bearer and requires an explicit
// assignment in the same writer snapshot. Callers hold the verified room
// effect fence through the requested authority mutation or protected read.
func (gate *relayAuthorityGate) RequireRelayOperator(ctx context.Context, tx *sql.Tx, bearer string,
	required relaypolicy.RelayOperatorScopes) (relaypolicy.RelayOperatorBinding, relaypolicy.RelayOperatorAssignment, error) {
	deny := relaypolicy.RelayOperatorBinding{}
	if gate == nil || gate.runtime == nil || gate.runtime.store == nil || required == 0 {
		return deny, relaypolicy.RelayOperatorAssignment{}, errRelayOperatorDenied
	}
	store := gate.runtime.store
	cutover, err := store.currentRelayOperatorCutover(ctx, tx)
	if err != nil {
		gate.noteOperatorDenial(1)
		return deny, relaypolicy.RelayOperatorAssignment{}, err
	}
	member, principal, err := store.runtimeIdentityForToken(ctx, tx, bearer)
	if err != nil {
		gate.noteOperatorDenial(2)
		return deny, relaypolicy.RelayOperatorAssignment{}, err
	}
	binding, err := relayOperatorBindingForMember(ctx, tx, gate.authority.scope, cutover, member, principal)
	if err != nil {
		gate.noteOperatorDenial(3)
		return deny, relaypolicy.RelayOperatorAssignment{}, err
	}
	assignment, err := relaypolicy.ReadRelayOperator(ctx, tx, binding)
	if err != nil {
		gate.noteOperatorDenial(4)
		return deny, relaypolicy.RelayOperatorAssignment{}, err
	}
	if assignment.Revision == 0 {
		gate.noteOperatorDenial(5)
		return deny, relaypolicy.RelayOperatorAssignment{}, errRelayOperatorDenied
	}
	if assignment.Retired {
		gate.noteOperatorDenial(6)
		return deny, relaypolicy.RelayOperatorAssignment{}, errRelayOperatorDenied
	}
	if !assignment.Scopes.Has(required) {
		gate.noteOperatorDenial(7)
		return deny, relaypolicy.RelayOperatorAssignment{}, errRelayOperatorDenied
	}
	return binding, assignment, nil
}

// retireProtectedRelayOperators updates the local authority ledger alongside
// the protected write. A missing or unreachable Host has no role here. A
// changed digest keeps the Relay gate closed until authority is re-established.
func (s *membershipStore) retireProtectedRelayOperators(ctx context.Context, tx *sql.Tx, profiles []string, device string) error {
	present, err := relayResetTableExists(ctx, tx, relaypolicy.RelayOperatorTable)
	if err != nil || !present {
		return err
	}
	scope, current, err := relayResetScope(ctx, tx)
	if err != nil || !current {
		return err
	}
	var assigned bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_operator_scopes
		WHERE relay_id=? AND generation_id=? AND retired=0)`, scope.RelayID, scope.GenerationID).Scan(&assigned); err != nil || !assigned {
		return err
	}
	cutover, err := s.currentRelayOperatorCutover(ctx, tx)
	if err != nil {
		return err
	}
	if err := verifyRelayWriteBoundary(ctx, tx, []string{relaypolicy.RelayOperatorTable}, true); err != nil {
		return err
	}
	if len(profiles) == 0 {
		_, err := relaypolicy.RetireRelayOperators(ctx, tx, scope, cutover, relaypolicy.RelayOperatorRetirement{DeviceID: device})
		return err
	}
	for _, profile := range profiles {
		if _, err := relaypolicy.RetireRelayOperators(ctx, tx, scope, cutover,
			relaypolicy.RelayOperatorRetirement{ProfileID: profile, DeviceID: device}); err != nil {
			return err
		}
	}
	return nil
}

func (s *membershipStore) protectedRelayPolicyWriter() *access.Store {
	return access.NewStoreWithClock(s.db, s.now).WithRelayOperatorRetirement(s.retireProtectedRelayOperators)
}
