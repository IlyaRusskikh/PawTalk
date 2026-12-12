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
	return device + firstContact, nil
}
