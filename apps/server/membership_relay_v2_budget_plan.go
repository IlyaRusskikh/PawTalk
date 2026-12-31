package main

import (
	"context"
	"database/sql"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

// The stopped F6 owner proposes one exact F7 head without modifying SQLite.
// Host approval authenticates the policy and makes PREPARED durable before the
// commit worker may invoke commitPreparedRelayV2BudgetMigration.
func (authority relayAuthorityDatabase) planRelayV2BudgetMigration(ctx context.Context, tx *sql.Tx,
	predecessor relayHostAuthorityHead, operation string,
	approved relaypolicy.DeviceMailboxBudgetSplitApproval) (relayHostAuthorityHead, error) {
	if authority.protocol != 6 || tx == nil || !predecessor.valid() ||
		predecessor.Revision == relayHostSafeInteger || !validHexID(operation, 64) ||
		operation == predecessor.Operation {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	current, err := authority.current(ctx, tx)
	if err != nil || current != predecessor {
		return relayHostAuthorityHead{}, errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if digest, err := relaypolicy.DeviceMailboxBudgetSplitDigest(authority.scope, approved); err != nil ||
		digest != approved.DecisionDigest {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	// This stopped transition preserves the exact physical v1 stream. A
	// shrink would require a separately qualified JetStream UpdateStream path.
	if approved.NextV1 != approved.PreviousV1 {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	pinned, err := relaypolicy.InspectDeviceMailboxBrokerBudget(ctx, tx, authority.scope, approved.PreviousV1)
	if err != nil || !pinned {
		return relayHostAuthorityHead{}, errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if present, err := relaypolicy.InspectDeviceMailboxBrokerBudgetV2(ctx, tx, authority.scope,
		approved.V2, approved.DecisionDigest); err != nil || present {
		return relayHostAuthorityHead{}, errors.Join(errRelayServerAuthorityMismatch, err)
	}
	projection := authority
	projection.f7Plan = &approved
	digest, err := projection.authorityDigestWithPreacceptPlan(ctx, tx, 7, true)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	return relayHostAuthorityHead{Revision: predecessor.Revision + 1, Operation: operation, Digest: digest}, nil
}

// Called only after an independently verified Host PREPARED head. A replay
// succeeds only when the exact F7 successor was already committed.
func (authority relayAuthorityDatabase) commitPreparedRelayV2BudgetMigration(ctx context.Context,
	predecessor, prepared relayHostAuthorityHead, approved relaypolicy.DeviceMailboxBudgetSplitApproval) error {
	if authority.protocol != 6 || !predecessor.valid() || !prepared.valid() ||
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
		f7 := authority
		f7.protocol = 7
		committed, check := f7.current(ctx, tx)
		if check == nil && committed == prepared {
			return tx.Commit()
		}
		return errRelayServerAuthorityMismatch
	}
	if current != predecessor {
		return errRelayServerAuthorityMismatch
	}
	planned, err := authority.planRelayV2BudgetMigration(ctx, tx, predecessor, prepared.Operation, approved)
	if err != nil || planned != prepared {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if err := relaypolicy.InstallHostQualifiedDeviceMailboxBudgetSplit(ctx, tx, authority.scope, approved); err != nil {
		return err
	}
	f7 := authority
	f7.protocol = 7
	digest, err := f7.authorityDigest(ctx, tx)
	if err != nil || digest != prepared.Digest {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=?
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
