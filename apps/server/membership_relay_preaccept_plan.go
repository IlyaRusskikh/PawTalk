package main

import (
	"context"
	"database/sql"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

// planRelayPreacceptMigration is read-only. It binds a prospective empty v4
// ledger and schema 2 to the exact committed v3 head. The Host must prepare
// this successor before a separate stopped worker may change the database.
func (authority relayAuthorityDatabase) planRelayPreacceptMigration(ctx context.Context, tx *sql.Tx,
	predecessor relayHostAuthorityHead, operation string) (relayHostAuthorityHead, error) {
	if tx == nil || !predecessor.valid() || predecessor.Revision == relayHostSafeInteger ||
		!validHexID(operation, 64) || operation == predecessor.Operation {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	current, err := authority.current(ctx, tx)
	if err != nil || current != predecessor {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	digest, err := authority.authorityDigestWithPreacceptPlan(ctx, tx, 4, true)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	return relayHostAuthorityHead{Revision: predecessor.Revision + 1, Operation: operation, Digest: digest}, nil
}

// commitPreparedRelayPreacceptMigration runs only in the stopped worker after
// Manager has durably staged the exact successor. The schema and authority
// head change in one SQLite transaction. Repeating an already committed exact
// successor is safe after a lost worker response.
func (authority relayAuthorityDatabase) commitPreparedRelayPreacceptMigration(ctx context.Context,
	predecessor, prepared relayHostAuthorityHead) error {
	if authority.protocol == 4 || !predecessor.valid() || !prepared.valid() ||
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
		v4 := authority
		v4.protocol = 4
		committed, checkErr := v4.current(ctx, tx)
		if checkErr == nil && committed == prepared {
			return tx.Commit()
		}
		return errRelayServerAuthorityMismatch
	}
	if current != predecessor {
		return errRelayServerAuthorityMismatch
	}
	planned, err := authority.planRelayPreacceptMigration(ctx, tx, predecessor, prepared.Operation)
	if err != nil || planned != prepared {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if err := relaypolicy.InstallOpaqueFriendPrototypeSchema(ctx, tx); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=2 WHERE id=1 AND version=1`)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	v4 := authority
	v4.protocol = 4
	digest, err := v4.authorityDigest(ctx, tx)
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
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	return tx.Commit()
}
