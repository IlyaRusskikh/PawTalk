package main

import (
	"context"
	"database/sql"
	"errors"

	"pawtalk/server/internal/relaypolicy"
)

// F7 holder markers require a separate stopped Host transition. Protocol 7
// remains byte-for-byte compatible; a v7 Server must reject the new table.
func (authority relayAuthorityDatabase) planFriendDecisionV7LeaseMarkerMigration(ctx context.Context,
	tx *sql.Tx, predecessor relayHostAuthorityHead, operation string) (relayHostAuthorityHead, error) {
	if authority.protocol != 7 || tx == nil || !predecessor.valid() ||
		predecessor.Revision == relayHostSafeInteger || !validHexID(operation, 64) ||
		operation == predecessor.Operation {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	current, err := authority.current(ctx, tx)
	if err != nil || current != predecessor {
		return relayHostAuthorityHead{}, errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if present, err := relayStrictRouteTablePresent(ctx, tx,
		relaypolicy.FriendDecisionV7LeaseMarkerTable); err != nil || present {
		return relayHostAuthorityHead{}, errors.Join(errRelayServerAuthorityMismatch, err)
	}
	projection := authority
	digest, err := projection.authorityDigestWithPreacceptPlan(ctx, tx, 8, true)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	return relayHostAuthorityHead{Revision: predecessor.Revision + 1,
		Operation: operation, Digest: digest}, nil
}

// Called only after Host persisted the exact PREPARED protocol-8 successor.
// A replay succeeds solely when that successor was already committed.
func (authority relayAuthorityDatabase) commitPreparedFriendDecisionV7LeaseMarkerMigration(ctx context.Context,
	predecessor, prepared relayHostAuthorityHead) error {
	if authority.protocol != 7 || !predecessor.valid() || !prepared.valid() ||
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
		f8 := authority
		f8.protocol = 8
		committed, check := f8.current(ctx, tx)
		if check == nil && committed == prepared {
			return tx.Commit()
		}
		return errRelayServerAuthorityMismatch
	}
	if current != predecessor {
		return errRelayServerAuthorityMismatch
	}
	planned, err := authority.planFriendDecisionV7LeaseMarkerMigration(ctx, tx,
		predecessor, prepared.Operation)
	if err != nil || planned != prepared {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if err := relaypolicy.InstallHostQualifiedFriendDecisionV7LeaseMarkers(ctx, tx); err != nil {
		return err
	}
	f8 := authority
	f8.protocol = 8
	digest, err := f8.authorityDigest(ctx, tx)
	if err != nil || digest != prepared.Digest {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=?
		WHERE id=1 AND relay_id=? AND generation_id=? AND revision=? AND operation=? AND digest=?`,
		prepared.Revision, prepared.Operation, prepared.Digest, authority.scope.RelayID,
		authority.scope.GenerationID, predecessor.Revision, predecessor.Operation, predecessor.Digest)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.Join(errRelayServerAuthorityMismatch, err)
	}
	return tx.Commit()
}
