package main

import (
	"context"
	"database/sql"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

// F5 remains readable until a stopped Host PREPARE makes this exact F6
// successor durable. No live mailbox operation selects protocol 6 here.
func (authority relayAuthorityDatabase) planRelaySuccessorPreKeyMigration(ctx context.Context, tx *sql.Tx,
	predecessor relayHostAuthorityHead, operation string) (relayHostAuthorityHead, error) {
	if authority.protocol != 5 || tx == nil || !predecessor.valid() ||
		predecessor.Revision == relayHostSafeInteger || !validHexID(operation, 64) ||
		operation == predecessor.Operation {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	current, err := authority.current(ctx, tx)
	if err != nil || current != predecessor {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	digest, err := authority.authorityDigestWithPreacceptPlan(ctx, tx, 6, true)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	return relayHostAuthorityHead{Revision: predecessor.Revision + 1, Operation: operation, Digest: digest}, nil
}

func (authority relayAuthorityDatabase) commitPreparedRelaySuccessorPreKeyMigration(ctx context.Context,
	predecessor, prepared relayHostAuthorityHead) error {
	if authority.protocol != 5 || !predecessor.valid() || !prepared.valid() ||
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
		f6 := authority
		f6.protocol = 6
		committed, check := f6.current(ctx, tx)
		if check == nil && committed == prepared {
			return tx.Commit()
		}
		return errRelayServerAuthorityMismatch
	}
	if current != predecessor {
		return errRelayServerAuthorityMismatch
	}
	planned, err := authority.planRelaySuccessorPreKeyMigration(ctx, tx, predecessor, prepared.Operation)
	if err != nil || planned != prepared {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if err := relaypolicy.InstallFriendDecisionSuccessorPreKeySchema(ctx, tx); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=4 WHERE id=1 AND version=3`)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	f6 := authority
	f6.protocol = 6
	digest, err := f6.authorityDigest(ctx, tx)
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
