//go:build linux

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayCapacityRestartServerSDomain = "pawtalk/relay-capacity/restart-server-s/v1"

type relayCapacityRestartPermit struct {
	phase              string
	sourceF            relayHostAuthorityHead
	sourceCRevision    uint64
	sourceCDigest      string
	serverSDigest      string
	brokerBudgetDigest string
	operation          string
	intentDigest       string
}

func relayCapacityRestartBudgetsMatch(budgets map[string]any, expected string) bool {
	if relayCapacityString(budgets, "state") != "PINNED" || !relayCapacityHex(expected, false) {
		return false
	}
	raw, err := json.Marshal(budgets)
	return err == nil && relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", raw) == expected
}

// renewInstalledRelayCoverage performs the one Host-permitted F change while
// the Relay has no owner. The mutation checks the old S/C and pinned budgets
// in the same SQLite transaction as the inactivity marker and F successor.
func renewInstalledRelayCoverage(ctx context.Context, store *membershipStore,
	binding relayHostBinding, secret [32]byte, transport standaloneRelayHostTransport,
	policy standaloneRelayPolicy, permit *relayCapacityRestartPermit) error {
	if ctx == nil || ctx.Err() != nil || store == nil || store.db == nil ||
		!binding.valid() || secret == [32]byte{} || transport == nil ||
		permit == nil || permit.phase != "INTENT" || !permit.sourceF.valid() ||
		!validHexID(permit.operation, 64) || !validHexID(permit.intentDigest, 64) ||
		!policy.embeddedBroker || policy.volatileBroker || !policy.trackGrantActivity ||
		policy.grantInactivity == nil || policy.grantInactivity.retirementAge() == 0 {
		return errRelayHostObservationDenied
	}
	sessions, err := newManagedRelaySessionRuntime(store, binding, policy.sessions, time.Now,
		func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
			relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
			return relaySessionAuthority{}, errRelaySessionDenied
		})
	if err != nil {
		return errRelayHostObservationDenied
	}
	defer sessions.stop()
	gate := &relayAuthorityGate{authority: startupRelayAuthority(store, binding), runtime: sessions,
		project: binding.Project, secret: secret, clock: time.Now,
		observe: transport.observe, transition: transport.transition,
		operatorDenials: &relayOperatorDenialLimiter{}}
	v3, err := qualifyRelayDenyPolicyStartup(ctx, gate, transport, "")
	if err != nil || !v3 {
		return errRelayHostObservationDenied
	}
	if err := gate.ensureGrantActivitySchema(ctx); err != nil {
		return err
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	verify := func(ctx context.Context, tx *sql.Tx) error {
		stored, exists, err := readRelayCapacityProjectionTx(ctx, tx)
		if err != nil || !exists || stored.revision != permit.sourceCRevision ||
			stored.digest != permit.sourceCDigest {
			return errRelayHostObservationDenied
		}
		if relayCapacityDigest(relayCapacityRestartServerSDomain, stored.projection) !=
			permit.serverSDigest {
			return errRelayHostObservationDenied
		}
		budgets, err := readRelayCapacityBrokerBudgetObservation(ctx, tx, gate.authority.scope)
		if err != nil || !relayCapacityRestartBudgetsMatch(budgets, permit.brokerBudgetDigest) {
			return errRelayHostObservationDenied
		}
		previous, err := readRelayInactivityCoverage(ctx, tx, gate.authority.scope)
		if err != nil || previous.runtime == "" || previous.runtime == gate.runtime.id {
			return errRelayHostObservationDenied
		}
		return nil
	}
	return gate.openGrantInactivityExact(ctx, policy.grantInactivity, permit.operation,
		&permit.sourceF, verify)
}

// getRestartF consumes a fresh Host challenge. A permit authorizes only the
// exact closed F transition; it is not an OPEN command or capacity policy.
func (client *relayCapacityNeutralClient) getRestartF(ctx context.Context,
	store *membershipStore, scope relaypolicy.FriendCodeScope) (*relayCapacityRestartPermit, error) {
	nonce, observation, err := client.currentObservation(ctx, store, scope)
	if err != nil {
		return nil, err
	}
	if observation["s"] == nil || observation["c"] == nil {
		return nil, nil
	}
	response, err := client.exchangeDomain(ctx, map[string]any{
		"kind": "GET_RESTART_F", "commandRevision": "0",
		"commandDigest": relayCapacityZeroDigest,
		"operationID":   relayCapacityZeroDigest, "state": "CLOSED",
		"observationNonce": nonce, "observation": observation,
	}, relayCapacityNeutralRestartFDomain)
	if err != nil || relayCapacityString(response, "sessionNonce") != client.session ||
		relayCapacityString(response, "commandRevision") != "0" ||
		relayCapacityString(response, "commandDigest") != relayCapacityZeroDigest ||
		relayCapacityString(response, "operationID") != relayCapacityZeroDigest ||
		relayCapacityString(response, "state") != "CLOSED" {
		return nil, errRelayCapacityNeutral
	}
	command, ok := response["command"].(map[string]any)
	if !ok || len(command) != 0 {
		return nil, errRelayCapacityNeutral
	}
	if relayCapacityString(response, "kind") == "RESTART_NONE" {
		return nil, nil
	}
	if relayCapacityString(response, "kind") != "RESTART_F" {
		return nil, errRelayCapacityNeutral
	}
	restart, ok := response["restart"].(map[string]any)
	if !ok || !relayCapacityFields(restart, []string{
		"phase", "sourceFRevision", "sourceFOperation", "sourceFHead",
		"sourceCRevision", "sourceCDigest", "serverSDigest",
		"brokerBudgetDigest", "renewOperationID", "intentDigest"}) {
		return nil, errRelayCapacityNeutral
	}
	phase := relayCapacityString(restart, "phase")
	if phase != "INTENT" && phase != "CLOSED" {
		return nil, errRelayCapacityNeutral
	}
	fRevision, err := strconv.ParseInt(relayCapacityString(restart, "sourceFRevision"), 10, 64)
	if err != nil || !relayCapacityDecimal(relayCapacityString(restart, "sourceFRevision"), true) ||
		fRevision >= relayHostSafeInteger {
		return nil, errRelayCapacityNeutral
	}
	cRevision, err := strconv.ParseUint(relayCapacityString(restart, "sourceCRevision"), 10, 64)
	if err != nil || !relayCapacityDecimal(relayCapacityString(restart, "sourceCRevision"), true) ||
		cRevision >= relayHostSafeInteger-1 {
		return nil, errRelayCapacityNeutral
	}
	for _, field := range []string{"sourceFOperation", "sourceFHead", "sourceCDigest",
		"serverSDigest", "brokerBudgetDigest", "renewOperationID", "intentDigest"} {
		if !relayCapacityHex(relayCapacityString(restart, field), false) {
			return nil, errRelayCapacityNeutral
		}
	}
	s, ok := observation["s"].(map[string]any)
	c, cOK := observation["c"].(map[string]any)
	f, fOK := observation["f"].(map[string]any)
	budgets, budgetOK := observation["brokerBudgets"].(map[string]any)
	budgetDigest := relayCapacityString(restart, "brokerBudgetDigest")
	rawS, err := json.Marshal(s)
	if !ok || !cOK || !fOK || !budgetOK || err != nil ||
		!relayCapacityRestartBudgetsMatch(budgets, budgetDigest) ||
		relayCapacityDigest(relayCapacityRestartServerSDomain, rawS) !=
			relayCapacityString(restart, "serverSDigest") ||
		relayCapacityString(c, "commandRevision") !=
			relayCapacityString(restart, "sourceCRevision") ||
		relayCapacityString(c, "commandDigest") !=
			relayCapacityString(restart, "sourceCDigest") {
		return nil, errRelayCapacityNeutral
	}
	source := relayHostAuthorityHead{Revision: fRevision,
		Operation: relayCapacityString(restart, "sourceFOperation"),
		Digest:    relayCapacityString(restart, "sourceFHead")}
	if !source.valid() || (phase == "INTENT" &&
		(relayCapacityString(f, "revision") != strconv.FormatInt(source.Revision, 10) ||
			relayCapacityString(f, "operation") != source.Operation ||
			relayCapacityString(f, "digest") != source.Digest)) ||
		(phase == "CLOSED" &&
			(relayCapacityString(f, "revision") != strconv.FormatInt(source.Revision+1, 10) ||
				relayCapacityString(f, "operation") != relayCapacityString(restart, "renewOperationID") ||
				relayCapacityString(f, "digest") == source.Digest)) {
		return nil, errRelayCapacityNeutral
	}
	return &relayCapacityRestartPermit{phase: phase, sourceF: source,
		sourceCRevision: cRevision, sourceCDigest: relayCapacityString(restart, "sourceCDigest"),
		serverSDigest:      relayCapacityString(restart, "serverSDigest"),
		brokerBudgetDigest: budgetDigest,
		operation:          relayCapacityString(restart, "renewOperationID"),
		intentDigest:       relayCapacityString(restart, "intentDigest")}, nil
}
