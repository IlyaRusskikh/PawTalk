package main

import (
	"context"
	"database/sql"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayStartupGenesisEnv = "PAWTALK_RELAY_GENESIS_OPERATION"

// The local plan command projects only the shipped schema in a private memory
// database. It does not inspect, initialize or update the managed room.
func planRelayGenesis(ctx context.Context, scope relaypolicy.FriendCodeScope, operation string) (relayHostAuthorityHead, error) {
	return planRelayGenesisWithSeed(ctx, scope, operation, nil)
}

func planRelayGenesisWithSeed(ctx context.Context, scope relaypolicy.FriendCodeScope, operation string,
	seed relayAuthorityMutation,
) (relayHostAuthorityHead, error) {
	return planRelayGenesisWithSeedProtocol(ctx, scope, operation, seed, 3)
}

func planRelayGenesisWithSeedProtocol(ctx context.Context, scope relaypolicy.FriendCodeScope, operation string,
	seed relayAuthorityMutation, protocol int,
) (relayHostAuthorityHead, error) {
	if !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) || !validHexID(operation, 64) {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	if protocol != 3 && protocol != 4 && protocol != 5 && protocol != 6 {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	defer tx.Rollback()
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		return relayHostAuthorityHead{}, err
	}
	if protocol >= 4 {
		if err := ensureRelayPreacceptGenesisSchema(ctx, tx); err != nil {
			return relayHostAuthorityHead{}, err
		}
	}
	if protocol >= 5 {
		if err := ensureRelayDecisionHeadGenesisSchema(ctx, tx); err != nil {
			return relayHostAuthorityHead{}, err
		}
	}
	if protocol == 6 {
		if err := ensureRelaySuccessorPreKeyGenesisSchema(ctx, tx); err != nil {
			return relayHostAuthorityHead{}, err
		}
	}
	if seed != nil {
		if err := seed(ctx, tx); err != nil {
			return relayHostAuthorityHead{}, err
		}
	}
	authority := relayAuthorityDatabase{db: db, scope: scope, maxRows: relayStartupMaxAuthorityRows, protocol: protocol}
	digest, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	return relayHostAuthorityHead{Revision: 1, Operation: operation, Digest: digest}, nil
}

func ensureRelayDecisionHeadGenesisSchema(ctx context.Context, tx *sql.Tx) error {
	var schema int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil {
		return err
	}
	present, err := relayFriendDecisionHeadTablePresent(ctx, tx)
	if err != nil {
		return err
	}
	if schema == 2 && !present {
		if err := relaypolicy.InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=3 WHERE id=1 AND version=2`)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errRelayServerAuthorityMismatch
		}
	} else if schema != 3 || !present {
		return errRelayServerAuthorityMismatch
	}
	return relaypolicy.EnsureSchema(ctx, tx)
}

func ensureRelaySuccessorPreKeyGenesisSchema(ctx context.Context, tx *sql.Tx) error {
	var schema int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil {
		return err
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayFriendDecisionSuccessorPreKeyTable)
	if err != nil || present || schema != 3 {
		return errRelayServerAuthorityMismatch
	}
	if err := relaypolicy.InstallFriendDecisionSuccessorPreKeySchema(ctx, tx); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=4 WHERE id=1 AND version=3`)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errRelayServerAuthorityMismatch
	}
	return relaypolicy.EnsureSchema(ctx, tx)
}

func ensureRelayPreacceptGenesisSchema(ctx context.Context, tx *sql.Tx) error {
	var schema int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil {
		return err
	}
	if schema == 1 {
		present, err := relayOpaqueAuthorityTables(ctx, tx)
		if err != nil || present {
			return errRelayServerAuthorityMismatch
		}
		if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=2 WHERE id=1 AND version=1`); err != nil {
			return err
		}
	} else if schema != 2 {
		return errRelayServerAuthorityMismatch
	}
	return relaypolicy.EnsureSchema(ctx, tx)
}

func verifyOrInitializeRelayStartup(ctx context.Context, store *membershipStore, binding relayHostBinding,
	operation string, secret [32]byte, clock func() time.Time, observe, genesis exchangeRelayHostObservation) error {
	if operation == "" {
		return verifyRelayStartupAuthority(ctx, store, binding, secret, clock, observe)
	}
	if store == nil || !binding.valid() || !validHexID(operation, 64) {
		return errRelayHostObservationDenied
	}
	authority := startupRelayAuthority(store, binding)
	if !authority.valid() {
		return errRelayHostObservationDenied
	}
	claimed, err := authority.hasRelayGenesis(ctx)
	if err != nil {
		return err
	}
	if claimed {
		return verifyRelayStartupAuthority(ctx, store, binding, secret, clock, observe)
	}
	head, err := planRelayGenesis(ctx, authority.scope, operation)
	if err != nil {
		return err
	}
	proof, err := queryRelayHostGenesis(ctx, binding, head, secret, clock, genesis)
	if err != nil {
		return err
	}
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !proof.matches(binding, authority.scope, head, clock()) {
		return errRelayHostObservationDenied
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		return err
	}
	if err := authority.installGenesis(ctx, tx, head); err != nil {
		return err
	}
	if !proof.matches(binding, authority.scope, head, clock()) {
		return errRelayHostObservationDenied
	}
	return tx.Commit()
}

func (authority relayAuthorityDatabase) hasRelayGenesis(ctx context.Context) (bool, error) {
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var table bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sqlite_schema
		WHERE type='table' AND name='relay_server_authority')`).Scan(&table)
	if err != nil || !table {
		return false, err
	}
	var head bool
	err = tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM relay_server_authority)").Scan(&head)
	return head, err
}
