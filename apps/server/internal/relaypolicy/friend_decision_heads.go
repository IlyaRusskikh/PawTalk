package relaypolicy

import (
	"context"
	"database/sql"
)

// The v5 Host-projected ledger is distinct from payload and transport ACKs.
// Rows are never deleted within a generation, including terminal tombstones.
func InstallFriendDecisionHeadSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	_, err := tx.ExecContext(ctx, `CREATE TABLE main.relay_friend_decision_heads (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL,
		requester_id TEXT NOT NULL, request_id TEXT NOT NULL, request_digest TEXT NOT NULL,
		recipient_id TEXT NOT NULL, current_device_id TEXT NOT NULL,
		epoch INTEGER NOT NULL CHECK (epoch >= 0 AND epoch <= 17),
		head_digest TEXT NOT NULL, phase TEXT NOT NULL CHECK (phase IN ('PENDING','ACTIVE','TRANSFERRING','CLOSED')),
		commitment_json TEXT NOT NULL DEFAULT '',
		pending_digest TEXT NOT NULL DEFAULT '', ack_digest TEXT NOT NULL DEFAULT '',
		closed_at_ms INTEGER NOT NULL DEFAULT 0 CHECK (closed_at_ms >= 0),
		PRIMARY KEY (relay_id,generation_id,requester_id,request_id),
		CHECK (length(requester_id)=64 AND length(request_id)=64 AND length(recipient_id)=64
			AND length(current_device_id)=64 AND length(request_digest)=64 AND length(head_digest)=64),
		CHECK (length(pending_digest) IN (0,64) AND length(ack_digest) IN (0,64)),
		CHECK (length(commitment_json) <= 2048),
		CHECK ((phase='TRANSFERRING') = (pending_digest != '')),
		CHECK (phase='TRANSFERRING' OR ack_digest=''),
		CHECK ((phase='PENDING') = (epoch=0)),
		CHECK ((phase='CLOSED') = (closed_at_ms > 0))
	) STRICT, WITHOUT ROWID`)
	return err
}

func requireFriendDecisionHeadSchema(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrUnsupportedSchema
	}
	var kind string
	var strict bool
	if err := tx.QueryRowContext(ctx, `SELECT type,strict FROM pragma_table_list
		WHERE schema='main' AND name='relay_friend_decision_heads'`).Scan(&kind, &strict); err != nil || kind != "table" || !strict {
		return ErrUnsupportedSchema
	}
	return nil
}
