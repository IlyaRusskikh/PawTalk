package relaypolicy

import (
	"context"
	"database/sql"
)

// V6 reservations are append-only for the lifetime of a Relay generation.
// A spent or revoked publication is never made available by deleting a row.
const FriendDecisionSuccessorPreKeyTable = "relay_friend_decision_successor_prekeys"

func InstallFriendDecisionSuccessorPreKeySchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_successor_prekeys (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		requester_id TEXT NOT NULL, request_id TEXT NOT NULL,
		request_digest TEXT NOT NULL, epoch INTEGER NOT NULL CHECK(epoch >= 2 AND epoch <= 17),
		decision_head_digest TEXT NOT NULL, successor_device_id TEXT NOT NULL,
		requester_device_id TEXT NOT NULL, requester_grant_id TEXT NOT NULL,
		successor_grant_id TEXT NOT NULL, requester_roster_head TEXT NOT NULL,
		successor_roster_head TEXT NOT NULL,
		ec_prekey_id INTEGER NOT NULL CHECK(ec_prekey_id >= 0 AND ec_prekey_id <= 4294967295),
		pq_prekey_id INTEGER NOT NULL CHECK(pq_prekey_id >= 0 AND pq_prekey_id <= 4294967295),
		operation_id TEXT NOT NULL,
		expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms > 0),
		revoked_at_ms INTEGER NOT NULL DEFAULT 0 CHECK(revoked_at_ms >= 0),
		PRIMARY KEY(relay_id,generation_id,requester_id,request_id,epoch,successor_device_id),
		UNIQUE(relay_id,generation_id,successor_device_id,ec_prekey_id),
		UNIQUE(relay_id,generation_id,successor_device_id,pq_prekey_id),
		CHECK(length(requester_id)=64 AND length(request_id)=64 AND length(request_digest)=64
			AND length(decision_head_digest)=64 AND length(successor_device_id)=64
			AND length(requester_device_id)=64 AND length(requester_roster_head)=64
			AND length(successor_roster_head)=64 AND length(operation_id)=64)
	) STRICT, WITHOUT ROWID`)
	return err
}

func requireFriendDecisionSuccessorPreKeySchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	var kind string
	var strict bool
	if err := tx.QueryRowContext(ctx, `SELECT type,strict FROM pragma_table_list
		WHERE schema='main' AND name=?`, FriendDecisionSuccessorPreKeyTable).Scan(&kind, &strict); err != nil || kind != "table" || !strict {
		return ErrUnsupportedSchema
	}
	return nil
}
