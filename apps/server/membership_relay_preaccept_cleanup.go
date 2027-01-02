package main

import (
	"context"
	"database/sql"

	"pawtalk/server/internal/relaypolicy"
)

// Opaque cleanup is a Host-observed maintenance operation. The observation
// stays held across broker fencing and SQLite release; losing it aborts the
// sweep before a reservation can be freed.
func (mailbox relayDeviceMailbox) reconcileOpaqueFriendEvents(ctx context.Context,
	sweep *relaypolicy.OpaqueFriendCleanupSweep, batch int) (int, error) {
	if mailbox.gate == nil || sweep == nil {
		return 0, relaypolicy.ErrOpaqueFriendDenied
	}
	var cleaner relaypolicy.DeviceMailboxCleanupBroker
	if route := mailbox.f8OpaqueCleanupBroker(); route != nil {
		cleaner = route
	} else if mailbox.qualifiedOpaqueFriendCapacity() {
		cleaner, _ = mailbox.broker.(relaypolicy.DeviceMailboxCleanupBroker)
	}
	if cleaner == nil {
		return 0, relaypolicy.ErrOpaqueFriendDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		return relaypolicy.EnsureSchema(ctx, tx)
	}); err != nil {
		return 0, err
	}
	return sweep.ReconcileChecked(held, gate.authority.db, cleaner, gate.authority.scope, gate.clock(), batch,
		func(ctx context.Context, tx *sql.Tx) error {
			return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
		})
}
