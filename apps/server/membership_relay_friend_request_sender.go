package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayFriendRequestSenderProof struct {
	Proof  relaySignalIdentityProof `json:"proof"`
	Roster relayRosterProof         `json:"roster"`
}

// A current recipient device can read sender authentication material only
// for its exact published, addressed request. No broker access is required.
func (mailbox relayDeviceMailbox) friendRequestSender(ctx context.Context, binding [32]byte, credential,
	senderID, requestID string, send func(context.Context, relayFriendRequestSenderProof) error) error {
	if mailbox.gate == nil || mailbox.friendRequests == nil || mailbox.signalPreKeys == nil || send == nil ||
		binding == [32]byte{} || !validHexID(senderID, 64) || !validHexID(requestID, 64) {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	scope := gate.authority.scope
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	var reply relayFriendRequestSenderProof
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
		address, expires, err := relaypolicy.ReadPublishedFriendRequestAddress(ctx, tx, scope, now,
			relaypolicy.FriendRequestDeliveryTarget{RequesterID: senderID, RequestID: requestID,
				RecipientID: session.Claim.ProfileID, RecipientDeviceID: session.Claim.DeviceID}, session.GrantID)
		if err != nil {
			return err
		}
		if json.Unmarshal([]byte(address.SenderSignalProof), &reply.Proof) != nil ||
			reply.Proof.ProfileID != senderID || reply.Proof.DeviceID != address.RequesterDeviceID {
			return relaypolicy.ErrFriendRequestJournal
		}
		senderExpiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), senderID, address.RequesterGrantID)
		if err != nil {
			return err
		}
		roster, err := loadRelayRoster(ctx, tx, scope, senderID)
		if err != nil {
			return err
		}
		if err := verifyRelaySignalIdentity(reply.Proof, roster, now); err != nil {
			return err
		}
		reply.Roster = roster.proof
		deadline = time.UnixMilli(min(session.ExpiresMS, expires.UnixMilli(), senderExpiry, roster.proof.Record.ExpiresMS))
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
	if err := send(handoff, reply); err != nil {
		return err
	}
	return handoff.Err()
}
