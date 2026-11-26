package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The exact authenticated recipient may settle its copy after durable
// storage. This is a Relay acknowledgment, never a sender delivery receipt.
func (mailbox relayDeviceMailbox) acknowledgeFriendRequest(ctx context.Context, binding [32]byte,
	credential, requesterID, requestID string, digest [sha256.Size]byte, send func(context.Context) error) error {
	if mailbox.gate == nil || mailbox.friendRequests == nil || mailbox.signalPreKeys == nil || send == nil ||
		binding == [32]byte{} || !validHexID(requesterID, 64) || !validHexID(requestID, 64) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		target := relaypolicy.FriendRequestDeliveryTarget{RequesterID: requesterID, RequestID: requestID,
			RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID, RequireAddress: true}
		expires, err := relaypolicy.AcknowledgeFriendRequest(ctx, tx, gate.authority.scope, gate.clock(),
			target, session.GrantID, digest)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(expires, time.UnixMilli(session.ExpiresMS))
		if !gate.clock().Before(deadline) {
			return errRelaySessionDenied
		}
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation)
	})
	if err != nil {
		return err
	}
	handoff, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff); err != nil {
		return err
	}
	return handoff.Err()
}

// This host operation serializes publication and deletion with the current
// authority. The HTTP request commits the ACK independently of broker I/O.
func (mailbox relayDeviceMailbox) reconcileFriendRequests(ctx context.Context,
	sweep *relaypolicy.FriendRequestCleanupSweep, batch int) (int, error) {
	cleaner, ok := mailbox.broker.(relaypolicy.DeviceMailboxCleanupBroker)
	if !ok || mailbox.gate == nil || mailbox.friendRequests == nil || mailbox.signalPreKeys == nil || sweep == nil {
		return 0, errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		present, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.FriendRequestSettlementTable)
		if err != nil {
			return err
		}
		if !present {
			return errRelaySessionDenied
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return sweep.Reconcile(held, gate.authority.db, cleaner, gate.authority.scope, gate.clock(), batch)
}
