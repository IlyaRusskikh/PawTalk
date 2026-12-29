package main

import (
	"context"
	"database/sql"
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
