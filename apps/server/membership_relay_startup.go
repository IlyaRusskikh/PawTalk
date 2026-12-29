package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayStartupBindingEnv = "PAWTALK_RELAY_HOST_BINDING"
const relayStartupMaxAuthorityRows = 100_000

func parseRelayStartupBinding(raw string) (relayHostBinding, error) {
	var binding relayHostBinding
	if len(raw) > 512 || json.Unmarshal([]byte(raw), &binding) != nil || !binding.valid() {
		return relayHostBinding{}, errRelayHostObservationDenied
	}
	canonical, err := json.Marshal(binding)
	if err != nil || string(canonical) != raw {
		return relayHostBinding{}, errRelayHostObservationDenied
	}
	return binding, nil
}

func verifyRelayStartupAuthority(ctx context.Context, store *membershipStore, binding relayHostBinding,
	secret [32]byte, clock func() time.Time, observe exchangeRelayHostObservation) error {
	if store == nil || !binding.valid() {
		return errRelayHostObservationDenied
	}
	authority := startupRelayAuthority(store, binding)
	if !authority.valid() {
		return errRelayHostObservationDenied
	}
	head, err := authority.readStartupHead(ctx)
	if err != nil {
		return err
	}
	proof, err := queryRelayHostObservation(ctx, binding, head, secret, clock, observe)
	if err != nil {
		return err
	}
	current, err := authority.readStartupHead(ctx)
	if err != nil {
		return err
	}
	if !proof.matches(binding, authority.scope, current, clock()) {
		return errRelayHostObservationDenied
	}
	return nil
}

func startupRelayAuthority(store *membershipStore, binding relayHostBinding) relayAuthorityDatabase {
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	return relayAuthorityDatabase{db: store.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
}

// Select only before taking a writer transaction. The common constructor is
// also used inside transactions on a one-connection database and must not do
// independent DB I/O. Host MAC/head verification still controls activation.
func selectStartupRelayAuthority(ctx context.Context, store *membershipStore,
	binding relayHostBinding) (relayAuthorityDatabase, error) {
	authority := startupRelayAuthority(store, binding)
	var present bool
	if err := store.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
		WHERE type='table' AND name='relay_policy_schema')`).Scan(&present); err != nil {
		return relayAuthorityDatabase{}, err
	}
	if !present {
		return authority, nil
	}
	var schema int
	if err := store.db.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil {
		return relayAuthorityDatabase{}, err
	}
	switch schema {
	case 1:
	case 2:
		authority.protocol = 4
	default:
		return relayAuthorityDatabase{}, errRelayServerAuthorityMismatch
	}
	return authority, nil
}

type relayDenyPolicyRuntimeTransport interface {
	exchangeDenyPolicy(context.Context, []byte) ([]byte, error)
}

// V3 is selected only by an authenticated current-head capability whose
// policy digest agrees with the exact SQL snapshot. A legacy host may not
// implement this exchange; its ordinary Host observation remains required.
func qualifyRelayDenyPolicyStartup(ctx context.Context, gate *relayAuthorityGate,
	transport standaloneRelayHostTransport, genesis string) (bool, error) {
	if gate == nil || gate.runtime == nil || genesis != "" {
		return false, nil
	}
	v3, ok := transport.(relayDenyPolicyRuntimeTransport)
	if !ok {
		return false, nil
	}
	head, err := gate.authority.readStartupHead(ctx)
	if err != nil {
		// The legacy initialization path diagnoses missing or corrupt genesis.
		return false, nil
	}
	binding := gate.runtime.hostBinding(gate.project)
	capability, err := queryRelayDenyPolicyCapability(ctx, binding, head, gate.secret, gate.clock,
		v3.exchangeDenyPolicy)
	if err != nil {
		// An older host has no discovery operation. A v3 Host refuses legacy
		// observation, so this cannot open a partially activated v3 Relay.
		return false, nil
	}
	if !capability.Available {
		return false, nil
	}
	tx, err := gate.authority.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	current, err := gate.authority.current(ctx, tx)
	if err != nil || current != head {
		return false, errRelayServerAuthorityMismatch
	}
	_, digest, err := readRelayDenyPolicyRows(ctx, tx, gate.authority.maxRows)
	if err != nil || digest != capability.PolicyDigest ||
		!capability.observation.matches(binding, gate.authority.scope, head, gate.clock()) {
		return false, errRelayDenyPolicyWire
	}
	gate.denyPolicy = v3.exchangeDenyPolicy
	return true, nil
}

func (authority relayAuthorityDatabase) readStartupHead(ctx context.Context) (relayHostAuthorityHead, error) {
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	defer tx.Rollback()
	return authority.current(ctx, tx)
}

// Checks one launch without delaying Community readiness. The diagnostic is
// not cached as permission for Relay requests.
func configuredStandaloneRelayIdentity() (relayHostBinding, string, bool, error) {
	raw, present := os.LookupEnv(relayStartupBindingEnv)
	if !present {
		return relayHostBinding{}, "", false, nil
	}
	binding, err := parseRelayStartupBinding(raw)
	operation := os.Getenv(relayStartupGenesisEnv)
	if err != nil || (operation != "" && !validHexID(operation, 64)) {
		return relayHostBinding{}, "", true, errRelayHostObservationDenied
	}
	return binding, operation, true, nil
}

// The no-owner check is strictly observational. Genesis is reserved for a
// qualified Relay owner, never for a Community-only diagnostic.
func verifyStandaloneRelayAuthorityDiagnostic(ctx context.Context, store *membershipStore, binding relayHostBinding,
	secret [32]byte, clock func() time.Time, observe exchangeRelayHostObservation) error {
	return verifyRelayStartupAuthority(ctx, store, binding, secret, clock, observe)
}

// A closed-only installed Server can prove the live F head to a v3 Host
// without acquiring a Relay owner. The capability is observational: even a
// matching F and deny-policy digest never grants a mailbox or creates S/C.
// An authenticated v2 OBSERVE is the only legacy discriminator. A v3 Host
// rejects it, after which an authenticated "available" v3 response is
// required; malformed or unauthenticated v3 replies never fall back to v2.
func verifyStandaloneRelayAuthorityDiagnosticV3(ctx context.Context, store *membershipStore, binding relayHostBinding,
	secret [32]byte, clock func() time.Time, exchange exchangeRelayDenyPolicy,
	observe exchangeRelayHostObservation) error {
	if store == nil || !binding.valid() || clock == nil {
		return errRelayHostObservationDenied
	}
	if err := verifyStandaloneRelayAuthorityDiagnostic(ctx, store, binding, secret, clock, observe); err == nil {
		return nil
	}
	authority := startupRelayAuthority(store, binding)
	head, err := authority.readStartupHead(ctx)
	if err != nil {
		return err
	}
	capability, err := queryRelayDenyPolicyCapability(ctx, binding, head, secret, clock, exchange)
	if err != nil || !capability.Available {
		return errRelayHostObservationDenied
	}
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := authority.current(ctx, tx)
	if err != nil || current != head {
		return errRelayHostObservationDenied
	}
	_, digest, err := readRelayDenyPolicyRows(ctx, tx, authority.maxRows)
	if err != nil || digest != capability.PolicyDigest ||
		!capability.observation.matches(binding, authority.scope, current, clock()) {
		return errRelayHostObservationDenied
	}
	return nil
}

func startStandaloneRelayAuthorityCheck(ctx context.Context, store *membershipStore) func() {
	binding, _, present, err := configuredStandaloneRelayIdentity()
	if !present {
		return func() {}
	}
	if err != nil {
		log.Print("DM Relay startup authority is unavailable.")
		return func() {}
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		retry := time.NewTicker(250 * time.Millisecond)
		defer retry.Stop()
		for checkCtx.Err() == nil {
			if err := verifyConfiguredStandaloneRelayAuthority(checkCtx, store, binding); err == nil {
				// This diagnostic runs only when standalone has no compiled Relay
				// owner. A matching Host head is not permission to serve a mailbox.
				log.Print("DM Relay Host authority head verified; Relay remains unavailable without a qualified launch owner.")
				return
			}
			select {
			case <-checkCtx.Done():
			case <-retry.C:
			}
		}
		if ctx.Err() == nil && checkCtx.Err() == context.DeadlineExceeded {
			log.Print("DM Relay startup authority is unavailable.")
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
