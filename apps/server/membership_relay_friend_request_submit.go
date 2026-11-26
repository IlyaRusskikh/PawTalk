package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayFriendRequestAlreadyReserved = errors.New("friend request already reserved")

type relayFriendRequestPolicy struct {
	issuance *relaypolicy.FriendCodeLimits
	limits   relaypolicy.FriendRequestQueueLimits
	maxTTL   time.Duration
}

type relayFriendRequestSubmission struct {
	RecipientID, RequestID, FriendCode string
	ExpiresAt                          time.Time
	Ciphertext                         []byte
}

type relayFriendRequestAccepted struct {
	Sequence  uint64
	ExpiresAt time.Time
}

// submitFriendRequest uses only the targeted request capability. This creates
// neither a direct route nor a conversation grant. Code use and reservation
// commit before any broker I/O, under the room authority fence.
func (mailbox relayDeviceMailbox) submitFriendRequest(ctx context.Context, binding [32]byte, credential string,
	input relayFriendRequestSubmission) (relayFriendRequestAccepted, error) {
	policy := mailbox.friendRequests
	if binding == [32]byte{} || mailbox.gate == nil || mailbox.broker == nil || policy == nil ||
		policy.maxTTL <= 0 || !validHexID(input.RecipientID, 64) || !validHexID(input.RequestID, 64) {
		return relayFriendRequestAccepted{}, errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	defer release()
	var envelope relaypolicy.FriendRequestEnvelope
	var admitted relaypolicy.FriendRequestAdmission
	var publishUntil time.Time
	started := gate.clock()
	if input.ExpiresAt.After(started.Add(min(policy.maxTTL, relaypolicy.MaxFriendRequestLifetime))) {
		return relayFriendRequestAccepted{}, relaypolicy.ErrFriendCodeUnavailable
	}
	operation, err := randomHex(32)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, relayRequestSubmit)
		if err != nil {
			return err
		}
		now := gate.clock()
		if now.UnixMilli() < started.UnixMilli() || !input.ExpiresAt.After(now) {
			return relaypolicy.ErrFriendCodeUnavailable
		}
		var recipientHead string
		var recipientRosterUntil time.Time
		if mailbox.signalPreKeys != nil {
			roster, err := loadRelayRoster(ctx, tx, gate.authority.scope, input.RecipientID)
			if err != nil {
				return err
			}
			if roster.quarantined || roster.proof.Record.ExpiresMS <= now.UnixMilli() {
				return errRelaySessionDenied
			}
			recipientHead = roster.head
			recipientRosterUntil = time.UnixMilli(roster.proof.Record.ExpiresMS)
		}
		envelope = relaypolicy.FriendRequestEnvelope{RequesterID: session.Claim.ProfileID,
			RequesterDeviceID: session.Claim.DeviceID, RequesterGrantID: session.GrantID,
			RequirePreKeyClaim: mailbox.signalPreKeys != nil, RecipientRosterHead: recipientHead,
			RecipientID: input.RecipientID, RequestID: input.RequestID,
			QueueExpiresAt: input.ExpiresAt, Ciphertext: input.Ciphertext}
		admitted, err = relaypolicy.ReserveFriendRequest(ctx, tx, gate.authority.scope, now,
			input.FriendCode, policy.limits, envelope)
		if err != nil {
			return err
		}
		if admitted.ExpiresAt.After(input.ExpiresAt) {
			return relaypolicy.ErrFriendRequestConflict
		}
		publishUntil = earlierRelayDeadline(time.UnixMilli(session.ExpiresMS), admitted.ExpiresAt)
		if !recipientRosterUntil.IsZero() {
			publishUntil = earlierRelayDeadline(publishUntil, recipientRosterUntil)
		}
		if !gate.clock().Before(publishUntil) || !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		if admitted.Duplicate {
			// plan rolls back and does not request another host transition.
			return errRelayFriendRequestAlreadyReserved
		}
		return nil
	})
	if err != nil && (!errors.Is(err, errRelayFriendRequestAlreadyReserved) || gate.runtime.authorityUncertain) {
		return relayFriendRequestAccepted{}, err
	}
	publish, cancel := context.WithTimeout(held, publishUntil.Sub(gate.clock()))
	defer cancel()
	sequence, err := relaypolicy.PublishReservedFriendRequest(publish, gate.authority.db,
		mailbox.broker, gate.authority.scope, gate.clock, envelope)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	if err := publish.Err(); err != nil {
		return relayFriendRequestAccepted{}, err
	}
	return relayFriendRequestAccepted{Sequence: sequence, ExpiresAt: admitted.ExpiresAt}, nil
}
