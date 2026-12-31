package main

import (
	"context"
	"database/sql"
	"errors"
)

// This transition is invoked only with a one-use migration operation supplied
// by the independent Host operator. A restored database cannot authorize it.
// Any failure after Host PREPARE leaves disclosure closed for explicit repair.
func migrateCommunityDisclosureConsentUnderHost(ctx context.Context, db *sql.DB,
	scope relayCommunityAuthorityScope, operationID string,
	client communityDisclosureHostRuntimeClient, probes ...*communityDisclosureGuardProbe) (func(context.Context) error, error) {
	if db == nil || !scope.valid() || client.scope != scope || !validHexID(operationID, 64) || ctx.Err() != nil {
		return nil, errCommunityDisclosureHead
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	defer tx.Rollback()
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil ||
		!communityDisclosureTriggersPresentBeforeConsent(ctx, tx) {
		return nil, errCommunityDisclosureHead
	}
	var existing int
	if tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.sqlite_master
		WHERE type='table' AND name='community_disclosure_consents'`).Scan(&existing) != nil || existing != 0 {
		return nil, errCommunityDisclosureHead
	}
	predecessor, err := readCommunityDisclosureHead(ctx, tx, scope, false)
	if err != nil || predecessor.Sequence >= relayHostSafeInteger || predecessor.OperationID == operationID {
		return nil, errCommunityDisclosureHead
	}
	headSerial, markerSerial, err := readCommunityDisclosureSerials(ctx, tx)
	if err != nil || headSerial != markerSerial {
		return nil, errCommunityDisclosureHead
	}
	digest, err := communityDisclosureAuthorityDigestBeforeConsent(ctx, tx)
	if err != nil || digest != predecessor.AuthorityDigest {
		return nil, errCommunityDisclosureHead
	}
	if err := client.beginMigration(ctx, predecessor, operationID); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := client.prepare(ctx, predecessor, predecessor.Sequence+1, operationID); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := installCommunityDisclosureConsentMigrationSchema(ctx, tx); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	successorDigest, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	successor := relayCommunityAuthorityHead{Sequence: predecessor.Sequence + 1,
		OperationID: operationID, AuthorityDigest: successorDigest}
	result, err := tx.ExecContext(ctx, `UPDATE main.community_disclosure_authority
		SET sequence=?,operation_id=?,authority_digest=? WHERE id=1 AND sequence=?
		AND operation_id=? AND authority_digest=? AND mutation_serial=?`, successor.Sequence,
		successor.OperationID, successor.AuthorityDigest, predecessor.Sequence,
		predecessor.OperationID, predecessor.AuthorityDigest, headSerial)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return nil, errCommunityDisclosureHead
	}
	if !communityDisclosureTriggersPresent(ctx, tx) {
		return nil, errCommunityDisclosureHead
	}
	if err := tx.Commit(); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := client.finalize(ctx, predecessor, successor); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := client.end(ctx, successor); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	return openCommunityDisclosureGuard(ctx, db, scope, client, probes...)
}

func installCommunityDisclosureConsentMigrationSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `CREATE TABLE main.community_disclosure_consents (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		owner_friends_profile_id TEXT NOT NULL, peer_friends_profile_id TEXT NOT NULL,
		community_profile_id TEXT NOT NULL,
		purpose TEXT NOT NULL CHECK(purpose='shared-community-card-v1'),
		revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
		state TEXT NOT NULL CHECK(state IN ('active','revoked')),
		friends_device_id TEXT NOT NULL, friends_roster_head TEXT NOT NULL,
		grant_id TEXT NOT NULL, community_device_id TEXT NOT NULL,
		action_digest TEXT NOT NULL,
		updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms>0),
		PRIMARY KEY(relay_id,generation_id,owner_friends_profile_id,peer_friends_profile_id,community_profile_id,purpose),
		CHECK(owner_friends_profile_id<>peer_friends_profile_id)
	) STRICT`); err != nil {
		return err
	}
	for _, trigger := range communityDisclosureExpectedTriggers[len(communityDisclosureExpectedTriggers)-3:] {
		if _, err := tx.ExecContext(ctx, trigger.createSQL); err != nil {
			return err
		}
	}
	return nil
}
