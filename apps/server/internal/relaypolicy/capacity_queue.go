package relaypolicy

import (
	"context"
	"database/sql"
)

// ChargedRelayQueuedBytes reads every logical ciphertext reservation charged to
// this generation. Call it in the same immediate writer transaction as the new
// reservation; expiry alone never releases a charge.
func ChargedRelayQueuedBytes(ctx context.Context, tx *sql.Tx, scope FriendCodeScope) (int64, error) {
	if tx == nil || !scope.valid() {
		return 0, ErrFriendRequestQueueFull
	}
	var device int64
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(m.ciphertext_bytes),0)
		FROM main.relay_device_mailbox AS m
		LEFT JOIN main.relay_device_mailbox_released AS d
		  USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		WHERE m.relay_id=? AND m.generation_id=? AND d.envelope_id IS NULL`,
		scope.RelayID, scope.GenerationID).Scan(&device)
	if err != nil {
		return 0, err
	}
	queue, err := friendRequestActiveQueueCTE(ctx, tx)
	if err != nil {
		return 0, err
	}
	var firstContact int64
	err = tx.QueryRowContext(ctx, queue+` SELECT COALESCE(SUM(ciphertext_bytes),0) FROM active`,
		sql.Named("relay", scope.RelayID), sql.Named("generation", scope.GenerationID)).Scan(&firstContact)
	if err != nil || device < 0 || firstContact < 0 || device > int64(^uint64(0)>>1)-firstContact {
		if err != nil {
			return 0, err
		}
		return 0, ErrFriendRequestQueueFull
	}
	used := device + firstContact
	var schema int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil {
		return 0, err
	}
	if schema == 2 {
		// Opaque rows remain charged after transport ACK or expiry. Neither is
		// proof that the broker has durably removed the ciphertext. The v2
		// tables are installed only by the stopped Host migration.
		for _, pair := range [][2]string{
			{"main.relay_friend_opaque_events", "main.relay_friend_opaque_event_released"},
			{"main.relay_friend_opaque_receipts", "main.relay_friend_opaque_receipt_released"},
		} {
			var bytes int64
			if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(j.ciphertext_bytes),0) FROM `+pair[0]+
				` AS j LEFT JOIN `+pair[1]+` AS r USING (relay_id,generation_id,event_id)`+
				` WHERE j.relay_id=? AND j.generation_id=? AND r.event_id IS NULL`,
				scope.RelayID, scope.GenerationID).Scan(&bytes); err != nil {
				return 0, err
			}
			if bytes < 0 || bytes > int64(^uint64(0)>>1)-used {
				return 0, ErrFriendRequestQueueFull
			}
			used += bytes
		}
	} else if schema != relaySchemaVersion {
		return 0, ErrFriendRequestQueueFull
	}
	return used, nil
}
