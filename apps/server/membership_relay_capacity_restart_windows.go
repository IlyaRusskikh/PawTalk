//go:build windows

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func restartWindowsCapacityManaged(ctx context.Context, store *membershipStore,
	session *relayWindowsOrdinaryAuthoritySession, launch *relayCapacityLaunchPlan,
	root, room string) (relayWindowsTransferredResources, string, error) {
	var empty relayWindowsTransferredResources
	if ctx == nil || ctx.Err() != nil || store == nil || session == nil || session.client == nil ||
		launch == nil || !session.client.discovery.current() {
		return empty, "", errRelayCapacityLifecycle
	}
	snapshot, err := pinWindowsRelayInstalledSnapshot(root, room, session.binding.Project,
		verifyWindowsRelayInstalledFileSecurity)
	if err != nil {
		return empty, "", fmt.Errorf("RESTART_SNAPSHOT: %w", errRelayCapacityLifecycle)
	}
	stateBinding := snapshot.digest
	snapshot.close()
	scope := relaypolicy.FriendCodeScope{RelayID: session.binding.RelayID,
		GenerationID: session.binding.Generation}
	policy, err := relayCapacityOperatorPolicy(scope, launch, relayCapacityOperatorCapabilities{
		checkpointBinding: stateBinding,
		requirePaused:     func(relayHostBinding) error { return errRelayCapacityLifecycle },
	})
	if err != nil {
		return empty, "", fmt.Errorf("RESTART_POLICY: %w", errRelayCapacityLifecycle)
	}
	permit, err := session.getRestartF(ctx, store)
	if err != nil || permit == nil {
		if err != nil {
			return empty, "", fmt.Errorf("RESTART_F_PERMIT: %w", err)
		}
		return empty, "", fmt.Errorf("RESTART_F_PERMIT: %w", errRelayCapacityLifecycle)
	}
	if err := renewWindowsRelayCapacityCoverage(ctx, store, session, policy, permit); err != nil {
		// A failed F commit can be ambiguous. Never retry the mutation blindly.
		return empty, "", fmt.Errorf("RESTART_F_COVERAGE: %w", err)
	}
	if err := session.confirmRestartF(ctx, store, permit); err != nil || permit.phase != "CLOSED" ||
		!validHexID(permit.restartClosedDigest, 64) {
		return empty, "", fmt.Errorf("RESTART_F_CONFIRM: %w", errRelayCapacityLifecycle)
	}
	resources, offeredBinding, err := session.claimRestartResources(ctx, store, launch, permit, root, room)
	if err != nil || offeredBinding != stateBinding {
		if err == nil {
			resources.close()
		}
		return empty, "", fmt.Errorf("RESTART_RESOURCES: %w", errRelayCapacityLifecycle)
	}
	return resources, stateBinding, nil
}

type windowsRelayCapacityRestartPermit struct {
	phase                    string
	sourceF                  relayHostAuthorityHead
	sourceCRevision          uint64
	sourceCDigest            string
	serverSDigest            string
	brokerBudgetDigest       string
	operation                string
	intentDigest             string
	predecessorRetiredDigest string
	restartClosedDigest      string
}

type windowsRelayCapacityAuthorityTransport struct {
	session *relayWindowsOrdinaryAuthoritySession
}

var _ relayDenyPolicyRuntimeTransport = windowsRelayCapacityAuthorityTransport{}

func (t windowsRelayCapacityAuthorityTransport) observe(ctx context.Context,
	r relayHostObservationRequest) (relayHostObservationResponse, error) {
	return t.session.exchange(ctx, "observe", r)
}
func (t windowsRelayCapacityAuthorityTransport) genesis(ctx context.Context,
	r relayHostObservationRequest) (relayHostObservationResponse, error) {
	return t.session.exchange(ctx, "genesis", r)
}
func (t windowsRelayCapacityAuthorityTransport) transition(ctx context.Context,
	r relayHostTransitionRequest) (relayHostObservationResponse, error) {
	return t.session.exchange(ctx, "transition", r)
}

func (t windowsRelayCapacityAuthorityTransport) exchangeDenyPolicy(ctx context.Context,
	request []byte) ([]byte, error) {
	return t.session.exchangeDenyPolicy(ctx, request)
}

// The successor has no Relay owner. It may advance F exactly once only after
// Host proves the predecessor is retired and grants this exact operation.
// The SQL verifier binds the old S/C and physical budgets to the same F write.
func renewWindowsRelayCapacityCoverage(ctx context.Context, store *membershipStore,
	session *relayWindowsOrdinaryAuthoritySession, policy standaloneRelayPolicy,
	permit *windowsRelayCapacityRestartPermit) error {
	if ctx == nil || ctx.Err() != nil || store == nil || store.db == nil ||
		session == nil || session.client == nil || !session.client.discovery.current() ||
		session.secret == [32]byte{} || session.genesis != "" ||
		permit == nil || permit.phase != "INTENT" || !permit.sourceF.valid() ||
		!validHexID(permit.operation, 64) || !validHexID(permit.intentDigest, 64) ||
		!validHexID(permit.predecessorRetiredDigest, 64) ||
		!policy.embeddedBroker || policy.volatileBroker || !policy.trackGrantActivity ||
		policy.grantInactivity == nil || policy.grantInactivity.retirementAge() == 0 {
		return fmt.Errorf("COVERAGE_INPUT: %w", errRelayCapacityLifecycle)
	}
	binding := session.binding
	transport := windowsRelayCapacityAuthorityTransport{session: session}
	sessions, err := newManagedRelaySessionRuntime(store, binding, policy.sessions, time.Now,
		func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
			relaySessionClaim, relayRequestScope, time.Time) (relaySessionAuthority, error) {
			return relaySessionAuthority{}, errRelaySessionDenied
		})
	if err != nil {
		return fmt.Errorf("COVERAGE_SESSION: %w", errRelayCapacityLifecycle)
	}
	defer sessions.stop()
	gate := &relayAuthorityGate{authority: startupRelayAuthority(store, binding), runtime: sessions,
		project: binding.Project, secret: session.secret, clock: time.Now,
		observe: transport.observe, transition: transport.transition,
		operatorDenials: &relayOperatorDenialLimiter{}}
	v3, err := qualifyRelayDenyPolicyStartup(ctx, gate, transport, "")
	if err != nil || !v3 {
		return fmt.Errorf("COVERAGE_STARTUP: %w", errRelayCapacityLifecycle)
	}
	if gate.ensureGrantActivitySchema(ctx) != nil {
		return fmt.Errorf("COVERAGE_SCHEMA: %w", errRelayCapacityLifecycle)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	stage := "COVERAGE_F_GATE"
	verify := func(ctx context.Context, tx *sql.Tx) error {
		stage = "COVERAGE_SQL_PROJECTION"
		stored, exists, err := readRelayCapacityProjectionTx(ctx, tx)
		if err != nil || !exists || stored.revision != permit.sourceCRevision ||
			stored.digest != permit.sourceCDigest ||
			relayCapacityDigest("pawtalk/relay-capacity/restart-server-s/v1", stored.projection) != permit.serverSDigest {
			return errRelayCapacityLifecycle
		}
		stage = "COVERAGE_SQL_BUDGET"
		budgets, err := readRelayCapacityBrokerBudgetObservation(ctx, tx, gate.authority.scope)
		if err != nil || relayCapacityString(budgets, "state") != "PINNED" {
			return errRelayCapacityLifecycle
		}
		raw, err := json.Marshal(budgets)
		if err != nil || relayCapacityDigest("pawtalk/relay-capacity/broker-budget/v1", raw) != permit.brokerBudgetDigest {
			return errRelayCapacityLifecycle
		}
		stage = "COVERAGE_SQL_PREVIOUS"
		previous, err := readRelayInactivityCoverage(ctx, tx, gate.authority.scope)
		if err != nil || previous.runtime == "" || previous.runtime == gate.runtime.id {
			return errRelayCapacityLifecycle
		}
		stage = "COVERAGE_F_COMMIT"
		return nil
	}
	if err := gate.openGrantInactivityExact(ctx, policy.grantInactivity,
		permit.operation, &permit.sourceF, verify); err != nil {
		return fmt.Errorf("%s: %w", stage, errRelayCapacityLifecycle)
	}
	return nil
}
