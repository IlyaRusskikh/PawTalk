package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
)

const FriendDecisionV7LeaseMarkerTable = "relay_friend_decision_v7_lease_markers"

// The marker is immutable authority state. The signed lease and original
// genesis remain available for exact decision/holder verification at send
// time; a generic opaque send must never accept a marked bearer.
func InstallFriendDecisionV7LeaseMarkerSchema(ctx context.Context, tx *sql.Tx) error {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return ErrUnsupportedSchema
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_v7_lease_markers (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, secret_digest BLOB NOT NULL,
		lease_json TEXT NOT NULL, genesis_json TEXT NOT NULL,
		PRIMARY KEY (relay_id,generation_id,secret_digest),
		FOREIGN KEY (relay_id,generation_id,secret_digest)
			REFERENCES relay_friend_opaque_capabilities (relay_id,generation_id,secret_digest),
		CHECK (length(secret_digest)=32), CHECK (length(lease_json)>0 AND length(lease_json)<=4096),
		CHECK (length(genesis_json)>0 AND length(genesis_json)<=2048)
	) STRICT, WITHOUT ROWID`)
	return err
}

// A stopped Host PREPARED transition alone may move policy schema 5 to 6.
func InstallHostQualifiedFriendDecisionV7LeaseMarkers(ctx context.Context, tx *sql.Tx) error {
	if ctx == nil || ctx.Err() != nil || tx == nil {
		return ErrUnsupportedSchema
	}
	var version int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&version); err != nil || version != 5 {
		return ErrUnsupportedSchema
	}
	if err := InstallFriendDecisionV7LeaseMarkerSchema(ctx, tx); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_policy_schema SET version=6 WHERE id=1 AND version=5`)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.Join(ErrUnsupportedSchema, err)
	}
	return EnsureSchema(ctx, tx)
}

func RecordFriendDecisionV7LeaseMarker(ctx context.Context, tx *sql.Tx, scope FriendCodeScope,
	digest [32]byte, leaseJSON, genesisJSON string) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !scope.valid() || digest == [32]byte{} || len(leaseJSON) == 0 ||
		len(leaseJSON) > 4096 || len(genesisJSON) == 0 || len(genesisJSON) > 2048 {
		return ErrOpaqueFriendDenied
	}
	var oldLease, oldGenesis string
	err := tx.QueryRowContext(ctx, `SELECT lease_json,genesis_json FROM main.relay_friend_decision_v7_lease_markers
		WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		scope.RelayID, scope.GenerationID, digest[:]).Scan(&oldLease, &oldGenesis)
	if err == nil {
		if oldLease != leaseJSON || oldGenesis != genesisJSON {
			return ErrOpaqueFriendConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_friend_decision_v7_lease_markers
		(relay_id,generation_id,secret_digest,lease_json,genesis_json) VALUES(?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, digest[:], leaseJSON, genesisJSON)
	return err
}

func FriendDecisionV7LeaseMarkerPresent(ctx context.Context, tx *sql.Tx,
	scope FriendCodeScope, digest [32]byte) (bool, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || !scope.valid() || digest == [32]byte{} {
		return false, ErrOpaqueFriendDenied
	}
	var present int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM main.relay_friend_decision_v7_lease_markers
		WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		scope.RelayID, scope.GenerationID, digest[:]).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && present == 1, err
}

func ReadFriendDecisionV7LeaseMarker(ctx context.Context, tx *sql.Tx,
	scope FriendCodeScope, digest [32]byte) (string, string, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || !scope.valid() || digest == [32]byte{} {
		return "", "", ErrOpaqueFriendDenied
	}
	var lease, genesis string
	err := tx.QueryRowContext(ctx, `SELECT lease_json,genesis_json
		FROM main.relay_friend_decision_v7_lease_markers
		WHERE relay_id=? AND generation_id=? AND secret_digest=?`,
		scope.RelayID, scope.GenerationID, digest[:]).Scan(&lease, &genesis)
	if err != nil || len(lease) == 0 || len(lease) > 4096 || len(genesis) == 0 || len(genesis) > 2048 {
		return "", "", ErrOpaqueFriendDenied
	}
	return lease, genesis, nil
}
