package main

import (
	"context"
	"database/sql"

	"pawtalk/server/internal/relaypolicy"
)

// A test or a stale Server field cannot turn the opaque lane on by supplying
// limits alone. Its generation and queue budget must come from the verified
// Host capacity proof for the same running Relay authority.
func (mailbox relayDeviceMailbox) qualifiedOpaqueFriendCapacity() bool {
	if mailbox.gate == nil || !relayPreacceptAuthorityProtocol(mailbox.gate.authority.protocol) {
		return false
	}
	return mailbox.qualifiedOpaqueFriendCapacityBase()
}

// Protocol 8 keeps the generic pre-accept lane closed. Only the exact F7
// issuer may use this Host-qualified capacity basis, with a signed budget
// and a marked capability in the same authority transaction.
func (mailbox relayDeviceMailbox) qualifiedOpaqueFriendCapacityBase() bool {
	if mailbox.opaqueFriendLimits == nil || mailbox.qualifiedCapacity == nil || mailbox.gate == nil {
		return false
	}
	scope := mailbox.gate.authority.scope
	capacity := mailbox.qualifiedCapacity
	limits := mailbox.opaqueFriendLimits
	return capacity.relayID == scope.RelayID && capacity.generation == scope.GenerationID &&
		capacity.maxQueuedBytes > 0 && capacity.messageTTL > 0 &&
		limits.MaxCapabilities > 0 && limits.MaxRetainedEvents > 0 && limits.MaxEventsPerCapability > 0 &&
		limits.MaxEnvelopeBytes > 0 && limits.MaxReservedBytes >= limits.MaxEnvelopeBytes &&
		limits.MaxReservedBytes <= capacity.maxQueuedBytes && limits.MaxLifetime > 0 &&
		limits.MaxLifetime <= relaypolicy.MaxOpaqueFriendEventLifetime &&
		limits.MaxLifetime <= capacity.messageTTL
}

// Called after a new reservation inside the same immediate writer. Exact
// duplicate reservations bypass this check because they consume no new bytes.
func (mailbox relayDeviceMailbox) checkOpaqueFriendQueuedReservation(ctx context.Context,
	tx *sql.Tx, scope relaypolicy.FriendCodeScope) error {
	if !mailbox.qualifiedOpaqueFriendCapacity() {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	return mailbox.checkOpaqueFriendQueuedReservationBase(ctx, tx, scope)
}

func (mailbox relayDeviceMailbox) checkOpaqueFriendQueuedReservationBase(ctx context.Context,
	tx *sql.Tx, scope relaypolicy.FriendCodeScope) error {
	if !mailbox.qualifiedOpaqueFriendCapacityBase() {
		return relaypolicy.ErrOpaqueFriendDenied
	}
	used, err := relaypolicy.ChargedRelayQueuedBytes(ctx, tx, scope)
	if err != nil {
		return err
	}
	if used > mailbox.qualifiedCapacity.maxQueuedBytes {
		return relaypolicy.ErrOpaqueFriendCapacity
	}
	return nil
}
