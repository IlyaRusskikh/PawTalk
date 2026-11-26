package main

import (
	"context"
	"database/sql"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayPendingFriendRequest struct {
	SenderID    string `json:"senderId"`
	RequestID   string `json:"requestId"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
}

// discoverFriendRequests reveals only metadata of committed publications for
// the exact recipient grant. Hold the room fence until the reply is complete.
func (mailbox relayDeviceMailbox) discoverFriendRequests(ctx context.Context, binding [32]byte, credential string,
	after relaypolicy.FriendRequestInboxKey,
	send func(context.Context, []relayPendingFriendRequest, *relaypolicy.FriendRequestInboxKey) error) error {
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.friendRequests == nil || send == nil {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var items []relayPendingFriendRequest
	var next *relaypolicy.FriendRequestInboxKey
	var deadline time.Time
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestReceive)
		if err != nil {
			return err
		}
		now := gate.clock()
		var rows []relaypolicy.FriendRequestInboxItem
		var continuation *relaypolicy.FriendRequestInboxKey
		if mailbox.signalPreKeys != nil {
			rows, continuation, err = relaypolicy.ListPublishedFriendRequestsForDevice(ctx, tx, gate.authority.scope,
				now, session.Claim.ProfileID, session.Claim.DeviceID, session.GrantID, after)
		} else {
			rows, continuation, err = relaypolicy.ListPublishedFriendRequests(ctx, tx, gate.authority.scope,
				now, session.Claim.ProfileID, session.GrantID, after)
		}
		if err != nil {
			return err
		}
		items = make([]relayPendingFriendRequest, 0, len(rows))
		next = continuation
		deadline = time.UnixMilli(session.ExpiresMS)
		for _, row := range rows {
			if !validHexID(row.RequesterID, 64) || !validHexID(row.RequestID, 64) {
				return relaypolicy.ErrFriendRequestJournal
			}
			deadline = earlierRelayDeadline(deadline, time.UnixMilli(row.ExpiresAtMS))
			items = append(items, relayPendingFriendRequest{row.RequesterID, row.RequestID, row.ExpiresAtMS})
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
	if err := send(handoff, items, next); err != nil {
		return err
	}
	return handoff.Err()
}
