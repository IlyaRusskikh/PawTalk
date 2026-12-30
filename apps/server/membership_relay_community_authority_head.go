package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

const communityDisclosureHeadTable = "community_disclosure_authority"

var errCommunityDisclosureHead = errors.New("Community disclosure authority head unavailable")

// Scope belongs to the Host record independently of the monotonic head.
type relayCommunityAuthorityScope struct {
	Project       string `json:"project"`
	ServerID      string `json:"serverId"`
	CutoverDigest string `json:"cutoverDigest"`
	RelayID       string `json:"relayId"`
	GenerationID  string `json:"generationId"`
}

type relayCommunityAuthorityHead struct {
	Sequence        int64  `json:"sequence"`
	OperationID     string `json:"operationId"`
	AuthorityDigest string `json:"authorityDigest"`
}

func (scope relayCommunityAuthorityScope) valid() bool {
	return strings.HasPrefix(scope.Project, "pawtalk-") &&
		validHexID(strings.TrimPrefix(scope.Project, "pawtalk-"), 12) && validHexID(scope.ServerID, 32) &&
		validHexID(scope.CutoverDigest, 64) && validHexID(scope.RelayID, 64) &&
		validHexID(scope.GenerationID, 64)
}

func (head relayCommunityAuthorityHead) valid() bool {
	return head.Sequence >= 1 && head.Sequence <= relayHostSafeInteger &&
		validHexID(head.OperationID, 64) && validHexID(head.AuthorityDigest, 64)
}

// This table is only installed by a separately authorized Host genesis. A
// restored Community database must never create its own trusted head.
func ensureCommunityDisclosureHeadSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `CREATE TABLE main.community_disclosure_mutation_marker (
		id INTEGER PRIMARY KEY CHECK(id=1), serial INTEGER NOT NULL
		CHECK(serial BETWEEN 0 AND 9007199254740991)
	) STRICT;
	INSERT INTO main.community_disclosure_mutation_marker(id,serial) VALUES(1,0);
	CREATE TABLE main.community_disclosure_authority (
		id INTEGER PRIMARY KEY CHECK(id=1),
		project TEXT NOT NULL, server_id TEXT NOT NULL, cutover_digest TEXT NOT NULL,
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		sequence INTEGER NOT NULL CHECK(sequence>0), operation_id TEXT NOT NULL,
		authority_digest TEXT NOT NULL,
		mutation_serial INTEGER NOT NULL CHECK(mutation_serial BETWEEN 0 AND 9007199254740991)
	) STRICT;
	CREATE TABLE main.community_disclosure_consents (
		relay_id TEXT NOT NULL,
		generation_id TEXT NOT NULL,
		owner_friends_profile_id TEXT NOT NULL,
		peer_friends_profile_id TEXT NOT NULL,
		community_profile_id TEXT NOT NULL,
		purpose TEXT NOT NULL CHECK(purpose='shared-community-card-v1'),
		revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
		state TEXT NOT NULL CHECK(state IN ('active','revoked')),
		friends_device_id TEXT NOT NULL,
		friends_roster_head TEXT NOT NULL,
		grant_id TEXT NOT NULL,
		community_device_id TEXT NOT NULL,
		action_digest TEXT NOT NULL,
		updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms>0),
		PRIMARY KEY(relay_id,generation_id,owner_friends_profile_id,peer_friends_profile_id,community_profile_id,purpose),
		CHECK(owner_friends_profile_id<>peer_friends_profile_id)
	) STRICT`); err != nil {
		return err
	}
	return installCommunityDisclosureMutationTriggers(ctx, tx)
}

func readCommunityDisclosureSerials(ctx context.Context, tx *sql.Tx) (int64, int64, error) {
	var headSerial, currentSerial int64
	if err := tx.QueryRowContext(ctx, `SELECT mutation_serial FROM main.community_disclosure_authority WHERE id=1`).Scan(&headSerial); err != nil {
		return 0, 0, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT serial FROM main.community_disclosure_mutation_marker WHERE id=1`).Scan(&currentSerial); err != nil {
		return 0, 0, errors.Join(errCommunityDisclosureHead, err)
	}
	if headSerial < 0 || currentSerial < 0 || currentSerial > relayHostSafeInteger {
		return 0, 0, errCommunityDisclosureHead
	}
	return headSerial, currentSerial, nil
}

func readCommunityDisclosureHead(ctx context.Context, tx *sql.Tx,
	scope relayCommunityAuthorityScope, verifyProjection bool,
) (relayCommunityAuthorityHead, error) {
	var denied relayCommunityAuthorityHead
	if tx == nil || !scope.valid() {
		return denied, errCommunityDisclosureHead
	}
	var observed relayCommunityAuthorityScope
	var head relayCommunityAuthorityHead
	err := tx.QueryRowContext(ctx, `SELECT project,server_id,cutover_digest,relay_id,generation_id,
		sequence,operation_id,authority_digest FROM main.community_disclosure_authority WHERE id=1`).
		Scan(&observed.Project, &observed.ServerID, &observed.CutoverDigest, &observed.RelayID,
			&observed.GenerationID, &head.Sequence, &head.OperationID, &head.AuthorityDigest)
	if err != nil || observed != scope || !head.valid() {
		return denied, errors.Join(errCommunityDisclosureHead, err)
	}
	if verifyProjection {
		if !communityDisclosureTriggersPresent(ctx, tx) {
			return denied, errCommunityDisclosureHead
		}
		headSerial, currentSerial, err := readCommunityDisclosureSerials(ctx, tx)
		if err != nil || headSerial != currentSerial {
			return denied, errors.Join(errCommunityDisclosureHead, err)
		}
		digest, err := communityDisclosureAuthorityDigest(ctx, tx)
		if err != nil || digest != head.AuthorityDigest {
			return denied, errors.Join(errCommunityDisclosureHead, err)
		}
	}
	return head, nil
}

// The caller obtains Host PREPARE before entering this transaction and Host
// FINALIZE only after it commits. No positive proof is available while Host
// is prepared or when the independent runtime continuity is unverified.
func commitPreparedCommunityDisclosure(ctx context.Context, db *sql.DB,
	scope relayCommunityAuthorityScope, predecessor relayCommunityAuthorityHead,
	nextSequence int64, operationID string,
	verifyHostPrepared func(context.Context, relayCommunityAuthorityHead, int64, string) error,
	mutate func(context.Context, *sql.Tx) error,
) (relayCommunityAuthorityHead, error) {
	var denied relayCommunityAuthorityHead
	if db == nil || !scope.valid() || !predecessor.valid() ||
		nextSequence != predecessor.Sequence+1 || nextSequence > relayHostSafeInteger ||
		!validHexID(operationID, 64) || operationID == predecessor.OperationID ||
		verifyHostPrepared == nil || mutate == nil {
		return denied, errCommunityDisclosureHead
	}
	if err := verifyHostPrepared(ctx, predecessor, nextSequence, operationID); err != nil {
		return denied, errors.Join(errCommunityDisclosureHead, err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return denied, err
	}
	defer tx.Rollback()
	current, err := readCommunityDisclosureHead(ctx, tx, scope, true)
	if err != nil || current != predecessor {
		return denied, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := mutate(ctx, tx); err != nil {
		return denied, err
	}
	digest, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		return denied, err
	}
	next := relayCommunityAuthorityHead{Sequence: nextSequence, OperationID: operationID,
		AuthorityDigest: digest}
	_, serial, err := readCommunityDisclosureSerials(ctx, tx)
	if err != nil {
		return denied, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.community_disclosure_authority
		SET sequence=?,operation_id=?,authority_digest=?,mutation_serial=? WHERE id=1 AND sequence=?
		AND operation_id=? AND authority_digest=?`, next.Sequence, next.OperationID, next.AuthorityDigest, serial,
		predecessor.Sequence, predecessor.OperationID, predecessor.AuthorityDigest)
	if err != nil {
		return denied, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return denied, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := tx.Commit(); err != nil {
		return denied, err
	}
	return next, nil
}
