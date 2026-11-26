package main

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayFriendResolutionReserved = errors.New("friend response already reserved")

type authorizedFriendResolution struct {
	key            relaypolicy.FriendRequestInboxKey
	requestExpires time.Time
	liveUntil      time.Time
}

func (mailbox relayDeviceMailbox) friendResolutionEnabled() bool {
	return mailbox.gate != nil && mailbox.broker != nil && mailbox.friendRequests != nil && mailbox.friendRequests.resolutions &&
		mailbox.signalPreKeys != nil
}

// Both directions are limited to one original addressed request. The local
// role and backing grant come from the session on this TLS connection.
func (gate *relayAuthorityGate) authorizeFriendResolution(ctx context.Context, tx *sql.Tx, binding [32]byte,
	credential string, key relaypolicy.FriendRequestInboxKey, responding bool,
) (authorizedFriendResolution, error) {
	scope := relayRequestSubmit
	if responding {
		scope = relayRequestReceive
	}
	session, err := gate.runtime.resolveAuthorized(ctx, tx, credential, binding, scope)
	if err != nil {
		return authorizedFriendResolution{}, err
	}
	if !responding {
		key.RequesterID = session.Claim.ProfileID
	}
	now := gate.clock()
	route, err := relaypolicy.ReadFriendResolutionRoute(ctx, tx, gate.authority.scope, now, key)
	if err != nil {
		return authorizedFriendResolution{}, err
	}
	localID, localDevice, localGrant := route.RequesterID, route.RequesterDeviceID, route.RequesterGrantID
	peerID, peerDevice := route.ResponderID, route.ResponderDeviceID
	if responding {
		localID, localDevice, localGrant = route.ResponderID, route.ResponderDeviceID, route.ResponderGrantID
		peerID, peerDevice = route.RequesterID, route.RequesterDeviceID
	}
	if session.Claim.ProfileID != localID || session.Claim.DeviceID != localDevice || session.GrantID != localGrant {
		return authorizedFriendResolution{}, errRelaySessionDenied
	}
	peer, err := loadRelayRoster(ctx, tx, gate.authority.scope, peerID)
	if err != nil {
		return authorizedFriendResolution{}, err
	}
	if peer.quarantined || !slices.ContainsFunc(peer.proof.Record.Devices, func(entry relayRosterDevice) bool {
		return entry.DeviceID == peerDevice
	}) {
		return authorizedFriendResolution{}, errRelaySessionDenied
	}
	deadline := time.UnixMilli(min(route.ExpiresAt.UnixMilli(), session.ExpiresMS, peer.proof.Record.ExpiresMS))
	if !now.Before(deadline) {
		return authorizedFriendResolution{}, errRelaySessionDenied
	}
	return authorizedFriendResolution{key: key, requestExpires: route.ExpiresAt, liveUntil: deadline}, nil
}

func (mailbox relayDeviceMailbox) submitFriendResolution(ctx context.Context, binding [32]byte,
	credential string, key relaypolicy.FriendRequestInboxKey, expiresAt time.Time, ciphertext []byte,
) (relayFriendRequestAccepted, error) {
	if !mailbox.friendResolutionEnabled() || binding == [32]byte{} || !validHexID(key.RequesterID, 64) ||
		!validHexID(key.RequestID, 64) || expiresAt.UnixMilli() <= 0 || len(ciphertext) == 0 {
		return relayFriendRequestAccepted{}, errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	defer release()
	operation, err := randomHex(32)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	var accepted relaypolicy.FriendResolutionRecord
	var deadline time.Time
	_, err = gate.changeObserved(held, observation, operation, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		admission, err := gate.authorizeFriendResolution(ctx, tx, binding, credential, key, true)
		if err != nil {
			return err
		}
		var duplicate bool
		accepted, duplicate, err = relaypolicy.ReserveFriendResolution(ctx, tx, gate.authority.scope, gate.clock(), key,
			mailbox.friendRequests.limits, earlierRelayDeadline(expiresAt, admission.requestExpires), ciphertext)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(admission.liveUntil, accepted.ExpiresAt)
		if !gate.clock().Before(deadline) || !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return errRelaySessionDenied
		}
		if duplicate {
			return errRelayFriendResolutionReserved
		}
		return nil
	})
	if err != nil && (!errors.Is(err, errRelayFriendResolutionReserved) || gate.runtime.authorityUncertain) {
		return relayFriendRequestAccepted{}, err
	}
	publish, cancel := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer cancel()
	sequence, err := relaypolicy.PublishReservedFriendResolution(publish, gate.authority.db, mailbox.broker,
		gate.authority.scope, gate.clock, key, ciphertext)
	if err != nil {
		return relayFriendRequestAccepted{}, err
	}
	if err := publish.Err(); err != nil {
		return relayFriendRequestAccepted{}, err
	}
	return relayFriendRequestAccepted{Sequence: sequence, ExpiresAt: accepted.ExpiresAt}, nil
}

func (mailbox relayDeviceMailbox) fetchFriendResolution(ctx context.Context, binding [32]byte, credential, requestID string,
	send func(context.Context, []byte, time.Time) error) error {
	if !mailbox.friendResolutionEnabled() || binding == [32]byte{} || !validHexID(requestID, 64) || send == nil {
		return errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return err
	}
	defer release()
	key := relaypolicy.FriendRequestInboxKey{RequestID: requestID}
	var deadline time.Time
	read := func() (relaypolicy.FriendResolutionRecord, error) {
		var record relaypolicy.FriendResolutionRecord
		err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
			if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
				return err
			}
			admission, err := gate.authorizeFriendResolution(ctx, tx, binding, credential, key, false)
			if err != nil {
				return err
			}
			key = admission.key
			record, err = relaypolicy.ReadFriendResolutionRecord(ctx, tx, gate.authority.scope, key)
			if err != nil {
				return err
			}
			if record.ExpiresAt.After(admission.requestExpires) {
				return errRelaySessionDenied
			}
			deadline = earlierRelayDeadline(admission.liveUntil, record.ExpiresAt)
			if record.Sequence == 0 || record.Acknowledged || record.Released || !gate.clock().Before(deadline) {
				return errRelaySessionDenied
			}
			return nil
		})
		return record, err
	}
	record, err := read()
	if err != nil {
		return err
	}
	lookup, stop := context.WithTimeout(held, deadline.Sub(gate.clock()))
	defer stop()
	ciphertext, err := relaypolicy.ReadPublishedFriendResolution(lookup, mailbox.broker, gate.authority.scope, key, record)
	if err != nil {
		return err
	}
	latest, err := read()
	if err != nil {
		return err
	}
	if latest != record {
		return errRelaySessionDenied
	}
	handoff, cancel := context.WithTimeout(lookup, deadline.Sub(gate.clock()))
	defer cancel()
	if err := handoff.Err(); err != nil {
		return err
	}
	if err := send(handoff, ciphertext, record.ExpiresAt); err != nil {
		return err
	}
	return handoff.Err()
}

func (mailbox relayDeviceMailbox) acknowledgeFriendResolution(ctx context.Context, binding [32]byte, credential,
	requestID string, digest [32]byte, send func(context.Context) error) error {
	if !mailbox.friendResolutionEnabled() || binding == [32]byte{} || !validHexID(requestID, 64) || send == nil {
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
		admission, err := gate.authorizeFriendResolution(ctx, tx, binding, credential,
			relaypolicy.FriendRequestInboxKey{RequestID: requestID}, false)
		if err != nil {
			return err
		}
		expiresAt, err := relaypolicy.AcknowledgeFriendResolution(ctx, tx, gate.authority.scope, gate.clock(), admission.key, digest)
		if err != nil {
			return err
		}
		deadline = earlierRelayDeadline(admission.liveUntil, expiresAt)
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

// The host may retire opaque reply bytes after ACK or expiry. The ledger
// releases the active charge only after the broker confirms absence.
func (mailbox relayDeviceMailbox) reconcileFriendResolutions(ctx context.Context, batch int) (int, error) {
	broker, ok := mailbox.broker.(relaypolicy.DeviceMailboxCleanupBroker)
	if !ok || !mailbox.friendResolutionEnabled() {
		return 0, errRelaySessionDenied
	}
	gate := mailbox.gate
	held, observation, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return 0, err
	}
	defer release()
	scope := gate.authority.scope
	var keys []relaypolicy.FriendRequestInboxKey
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		var err error
		keys, err = relaypolicy.ListFriendResolutionCleanup(ctx, tx, scope, gate.clock(), batch)
		return err
	})
	if err != nil {
		return 0, err
	}
	count := 0
	var sweepErr error
	for _, key := range keys {
		if !gate.runtime.matchesHostObservation(gate.project, observation.head, observation) {
			return count, errors.Join(sweepErr, errRelaySessionDenied)
		}
		changed, err := relaypolicy.ReconcileFriendResolution(held, gate.authority.db, broker, scope, gate.clock(), key)
		if err != nil {
			sweepErr = errors.Join(sweepErr, err)
			continue
		}
		if changed {
			count++
		}
	}
	return count, sweepErr
}
