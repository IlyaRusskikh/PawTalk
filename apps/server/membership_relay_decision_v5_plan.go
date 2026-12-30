package main

import (
	"context"
	"database/sql"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

// The stopped Host first prepares this exact v4→v5 successor. Planning is
// read-only, including on an old volume; an empty decision ledger is included
// in the v5 digest only after the prepared migration commits.
func (authority relayAuthorityDatabase) planRelayDecisionHeadMigration(ctx context.Context, tx *sql.Tx,
	predecessor relayHostAuthorityHead, operation string) (relayHostAuthorityHead, error) {
	if authority.protocol != 4 || tx == nil || !predecessor.valid() ||
		predecessor.Revision == relayHostSafeInteger || !validHexID(operation, 64) ||
		operation == predecessor.Operation {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	current, err := authority.current(ctx, tx)
	if err != nil || current != predecessor {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	digest, err := authority.authorityDigestWithPreacceptPlan(ctx, tx, 5, true)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	return relayHostAuthorityHead{Revision: predecessor.Revision + 1, Operation: operation, Digest: digest}, nil
}

// Repeating the exact committed successor after a lost response is safe.
// PREPARE is external to this worker and must already be durable on the Host.
func (authority relayAuthorityDatabase) commitPreparedRelayDecisionHeadMigration(ctx context.Context,
	predecessor, prepared relayHostAuthorityHead) error {
	if authority.protocol != 4 || !predecessor.valid() || !prepared.valid() ||
		prepared.Revision != predecessor.Revision+1 || prepared.Operation == predecessor.Operation {
		return errRelayServerAuthorityMismatch
	}
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := authority.current(ctx, tx)
	if err != nil {
		if !errors.Is(err, errRelayServerAuthorityMismatch) {
			return err
		}
		v5 := authority
		v5.protocol = 5
		committed, check := v5.current(ctx, tx)
		if check == nil && committed == prepared {
			return tx.Commit()
		}
		return errRelayServerAuthorityMismatch
	}
	if current != predecessor {
		return errRelayServerAuthorityMismatch
	}
	planned, err := authority.planRelayDecisionHeadMigration(ctx, tx, predecessor, prepared.Operation)
	if err != nil || planned != prepared {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if err := relaypolicy.InstallFriendDecisionHeadSchema(ctx, tx); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=3 WHERE id=1 AND version=2`)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	v5 := authority
	v5.protocol = 5
	digest, err := v5.authorityDigest(ctx, tx)
	if err != nil || digest != prepared.Digest {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	result, err = tx.ExecContext(ctx, `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=?
		WHERE id=1 AND relay_id=? AND generation_id=? AND revision=? AND operation=? AND digest=?`,
		prepared.Revision, prepared.Operation, prepared.Digest, authority.scope.RelayID, authority.scope.GenerationID,
		predecessor.Revision, predecessor.Operation, predecessor.Digest)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	return tx.Commit()
}
