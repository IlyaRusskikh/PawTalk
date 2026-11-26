package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayDirectRoutePairDevice struct {
	ProfileID, DeviceID string
}

type relayDirectRoutePairParticipant struct {
	Device              relayDirectRoutePairDevice
	GrantID, RosterHead string
}

// This is the input from a trusted consent verifier, with both participants
// agreeing to the same scope, devices, grants, expiry and expected revisions
// in First→Second and Second→First order. PolicyExpiresAtMS is the current
// limit approved by the host policy. The caller verifies consent and policy
// within the authority mutation. A transport acknowledgment is insufficient.
type relayVerifiedDirectRoutePairConsent struct {
	Scope                          relaypolicy.FriendCodeScope
	First, Second                  relayDirectRoutePairParticipant
	ExpectedRevisions              [2]int64
	ExpiresAtMS, PolicyExpiresAtMS int64
}

// The caller authenticates the actor and the revocation for this exact pair,
// scope and revision vector. Either of the two original devices can stop
// delivery in both directions, including when a backing grant has expired.
type relayVerifiedDirectRoutePairRevocation struct {
	Scope                relaypolicy.FriendCodeScope
	First, Second, Actor relayDirectRoutePairDevice
	ExpectedRevisions    [2]int64
}

func directRoutePairAddresses(first, second relayDirectRoutePairDevice) [2]relaypolicy.DeviceEnvelopeAddress {
	return [2]relaypolicy.DeviceEnvelopeAddress{
		{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: first.ProfileID, SenderDeviceID: first.DeviceID},
			RecipientID: second.ProfileID, RecipientDeviceID: second.DeviceID},
		{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: second.ProfileID, SenderDeviceID: second.DeviceID},
			RecipientID: first.ProfileID, RecipientDeviceID: first.DeviceID},
	}
}

func validDirectRoutePairMutation(tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
	address relaypolicy.DeviceEnvelopeAddress, expected [2]int64) bool {
	return tx != nil && validHexID(scope.RelayID, 64) && validHexID(scope.GenerationID, 64) &&
		now.UnixMilli() > 0 && validRelayDirectPair(address) && address.SenderID != address.RecipientID &&
		expected[0] >= 0 && expected[0] < relayHostSafeInteger && expected[1] >= 0 && expected[1] < relayHostSafeInteger
}

func loadDirectRoutePair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	addresses [2]relaypolicy.DeviceEnvelopeAddress) ([2]relayDirectRoutePermission, error) {
	var current [2]relayDirectRoutePermission
	for i, address := range addresses {
		permission, err := loadRelayDirectRoute(ctx, tx, scope, address)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return current, err
		}
		current[i] = permission
	}
	return current, nil
}

// Run inside the existing relayAuthorityGate.change callback. An exact
// still-live replay returns unchanged, so the caller can skip a new Host
// transition. New consent uses both current roster heads and revision bases.
func storeRelayDirectRoutePair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	now time.Time, consent relayVerifiedDirectRoutePairConsent) (bool, error) {
	addresses := directRoutePairAddresses(consent.First.Device, consent.Second.Device)
	expected := consent.ExpectedRevisions
	if consent.Scope != scope || !validDirectRoutePairMutation(tx, scope, now, addresses[0], expected) ||
		consent.ExpiresAtMS <= now.UnixMilli() || consent.ExpiresAtMS > consent.PolicyExpiresAtMS ||
		consent.PolicyExpiresAtMS > relayHostSafeInteger {
		return false, errRelayDirectRouteDenied
	}
	participants := [2]relayDirectRoutePairParticipant{consent.First, consent.Second}
	var next [2]relayDirectRoutePermission
	for i, participant := range participants {
		if !validHexID(participant.RosterHead, 64) {
			return false, errRelayDirectRouteDenied
		}
		roster, err := loadRelayRoster(ctx, tx, scope, participant.Device.ProfileID)
		if err != nil || roster.head != participant.RosterHead {
			return false, errRelayDirectRouteDenied
		}
		address := addresses[i]
		next[i] = relayDirectRoutePermission{SenderID: address.SenderID, SenderDeviceID: address.SenderDeviceID,
			RecipientID: address.RecipientID, RecipientDeviceID: address.RecipientDeviceID,
			SenderGrantID: participant.GrantID, RecipientGrantID: participants[1-i].GrantID,
			Revision: expected[i] + 1, ExpiresAtMS: consent.ExpiresAtMS}
	}
	if _, err := directRouteRosterDeadline(ctx, tx, scope, addresses[0], now); err != nil {
		return false, err
	}
	window, err := directPermissionDeadline(ctx, tx, now, next[0])
	if err != nil || window.UnixMilli() != consent.ExpiresAtMS {
		return false, errRelayDirectRouteDenied
	}
	current, err := loadDirectRoutePair(ctx, tx, scope, addresses)
	if err != nil || current == next {
		return false, err
	}
	for i, permission := range current {
		if permission.Revision != expected[i] {
			return false, errRelayDirectRouteDenied
		}
	}
	return writeDirectRoutePair(ctx, tx, scope, now, current, next)
}

// Run inside the same Host transition as for grants. Revoking closes all
// existing active directions. Repeating a closed pair is a no-op and a stale
// revocation cannot modify an active pair whose revision has advanced.
func revokeRelayDirectRoutePair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	now time.Time, revocation relayVerifiedDirectRoutePairRevocation) (bool, error) {
	addresses := directRoutePairAddresses(revocation.First, revocation.Second)
	expected := revocation.ExpectedRevisions
	if revocation.Scope != scope || !validDirectRoutePairMutation(tx, scope, now, addresses[0], expected) ||
		(revocation.Actor != revocation.First && revocation.Actor != revocation.Second) {
		return false, errRelayDirectRouteDenied
	}
	current, err := loadDirectRoutePair(ctx, tx, scope, addresses)
	if err != nil {
		return false, err
	}
	if current[0].Revision == 0 && current[1].Revision == 0 {
		return false, errRelayDirectRouteDenied
	}
	next := current
	for i, permission := range current {
		if permission.Revision != 0 && !permission.Revoked {
			next[i].Revision++
			next[i].Revoked = true
		}
	}
	if current == next {
		return false, nil
	}
	for i, permission := range current {
		if permission.Revision != expected[i] {
			return false, errRelayDirectRouteDenied
		}
	}
	return writeDirectRoutePair(ctx, tx, scope, now, current, next)
}

func writeDirectRoutePair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
	current, next [2]relayDirectRoutePermission) (bool, error) {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT relay_direct_route_pair`); err != nil {
		return false, err
	}
	var err error
	for i, permission := range next {
		if current[i] == permission {
			continue
		}
		if err = storeRelayDirectRoute(ctx, tx, scope, now, current[i].Revision, permission); err != nil {
			break
		}
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `RELEASE relay_direct_route_pair`)
		if err == nil {
			return true, nil
		}
	}
	cleanup := context.WithoutCancel(ctx)
	if _, rollbackErr := tx.ExecContext(cleanup, `ROLLBACK TO relay_direct_route_pair`); rollbackErr != nil {
		return false, errors.Join(err, rollbackErr, tx.Rollback())
	}
	if _, releaseErr := tx.ExecContext(cleanup, `RELEASE relay_direct_route_pair`); releaseErr != nil {
		return false, errors.Join(err, releaseErr, tx.Rollback())
	}
	return false, err
}
