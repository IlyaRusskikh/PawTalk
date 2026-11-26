package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayDirectRoutePermission struct {
	SenderID, SenderDeviceID, RecipientID, RecipientDeviceID string
	SenderGrantID, RecipientGrantID                          string
	Revision, ExpiresAtMS                                    int64
	Revoked                                                  bool
}

func (permission relayDirectRoutePermission) address() relaypolicy.DeviceEnvelopeAddress {
	return relaypolicy.DeviceEnvelopeAddress{
		DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: permission.SenderID, SenderDeviceID: permission.SenderDeviceID},
		RecipientID:       permission.RecipientID, RecipientDeviceID: permission.RecipientDeviceID,
	}
}

func validRelayDirectPair(address relaypolicy.DeviceEnvelopeAddress) bool {
	return validHexID(address.SenderID, 64) && validHexID(address.SenderDeviceID, 64) &&
		validHexID(address.RecipientID, 64) && validHexID(address.RecipientDeviceID, 64) &&
		(address.SenderID != address.RecipientID || address.SenderDeviceID != address.RecipientDeviceID)
}

func relayStrictRouteTablePresent(ctx context.Context, tx membershipIdentityQuery, table string) (bool, error) {
	var kind string
	var strict bool
	err := tx.QueryRowContext(ctx, `
		SELECT type, strict FROM pragma_table_list
		WHERE schema='main' AND name=? COLLATE NOCASE`, table).Scan(&kind, &strict)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != "table" || !strict {
		return false, errRelayServerAuthorityMismatch
	}
	return true, nil
}

func loadRelayDirectRoute(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	address relaypolicy.DeviceEnvelopeAddress) (relayDirectRoutePermission, error) {
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectRoutePermissionTable)
	if err != nil {
		return relayDirectRoutePermission{}, err
	}
	if !present {
		return relayDirectRoutePermission{}, errRelayDirectRouteDenied
	}
	permission := relayDirectRoutePermission{SenderID: address.SenderID, SenderDeviceID: address.SenderDeviceID,
		RecipientID: address.RecipientID, RecipientDeviceID: address.RecipientDeviceID}
	err = tx.QueryRowContext(ctx, `
		SELECT sender_grant_id,recipient_grant_id,revision,expires_at_ms,revoked
		FROM main.relay_direct_route_permissions WHERE relay_id=? AND generation_id=?
		  AND sender_id=? AND sender_device_id=? AND recipient_id=? AND recipient_device_id=?`,
		scope.RelayID, scope.GenerationID, address.SenderID, address.SenderDeviceID, address.RecipientID, address.RecipientDeviceID).
		Scan(&permission.SenderGrantID, &permission.RecipientGrantID, &permission.Revision, &permission.ExpiresAtMS, &permission.Revoked)
	return permission, err
}

func directPermissionDeadline(ctx context.Context, tx membershipIdentityQuery, now time.Time,
	permission relayDirectRoutePermission) (time.Time, error) {
	if permission.Revoked || permission.ExpiresAtMS <= now.UnixMilli() ||
		permission.Revision < 1 || permission.Revision > relayHostSafeInteger {
		return time.Time{}, errRelayDirectRouteDenied
	}
	sender, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), permission.SenderID, permission.SenderGrantID)
	if err != nil {
		return time.Time{}, errRelayDirectRouteDenied
	}
	recipient, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), permission.RecipientID, permission.RecipientGrantID)
	if err != nil {
		return time.Time{}, errRelayDirectRouteDenied
	}
	return time.UnixMilli(min(permission.ExpiresAtMS, sender, recipient)), nil
}

func authorizeStoredRelayDirectRoute(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	address relaypolicy.DeviceEnvelopeAddress, now time.Time) (relayDirectRouteWindow, error) {
	if !validRelayDirectPair(address) {
		return relayDirectRouteWindow{}, errRelayDirectRouteDenied
	}
	permission, err := loadRelayDirectRoute(ctx, tx, scope, address)
	if err != nil {
		return relayDirectRouteWindow{}, errRelayDirectRouteDenied
	}
	deadline, err := directPermissionDeadline(ctx, tx, now, permission)
	if err != nil {
		return relayDirectRouteWindow{}, err
	}
	return relayDirectRouteWindow{
		SenderGrantID: permission.SenderGrantID, RecipientGrantID: permission.RecipientGrantID,
		ExpiresAt: deadline, Revision: permission.Revision,
	}, nil
}

// storeRelayDirectRoute is for a deterministic mutation through
// relayAuthorityGate.change. The caller authenticates the actual recipient
// consent or revocation and applicable policy before staging it.
func storeRelayDirectRoute(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	now time.Time, expectedRevision int64, next relayDirectRoutePermission) error {
	address := next.address()
	if tx == nil || !validRelayDirectPair(address) || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		expectedRevision < 0 || expectedRevision >= relayHostSafeInteger || next.Revision != expectedRevision+1 ||
		now.UnixMilli() <= 0 {
		return errRelayDirectRouteDenied
	}
	previous, err := loadRelayDirectRoute(ctx, tx, scope, address)
	if errors.Is(err, sql.ErrNoRows) && expectedRevision == 0 && !next.Revoked {
		// An absent pair can only receive its first authorization.
	} else if err != nil || previous.Revision != expectedRevision || expectedRevision == 0 {
		return errRelayDirectRouteDenied
	}
	if next.Revoked {
		if previous.Revoked || previous.SenderGrantID != next.SenderGrantID ||
			previous.RecipientGrantID != next.RecipientGrantID || previous.ExpiresAtMS != next.ExpiresAtMS {
			return errRelayDirectRouteDenied
		}
	} else {
		window, err := directPermissionDeadline(ctx, tx, now, next)
		if err != nil || window.UnixMilli() != next.ExpiresAtMS {
			return errRelayDirectRouteDenied
		}
		if _, err := directRouteRosterDeadline(ctx, tx, scope, address, now); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_direct_route_permissions
		 (relay_id,generation_id,sender_id,sender_device_id,recipient_id,recipient_device_id,
		  sender_grant_id,recipient_grant_id,revision,expires_at_ms,revoked)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (relay_id,generation_id,sender_id,sender_device_id,recipient_id,recipient_device_id)
		DO UPDATE SET sender_grant_id=excluded.sender_grant_id,recipient_grant_id=excluded.recipient_grant_id,
		 revision=excluded.revision,expires_at_ms=excluded.expires_at_ms,revoked=excluded.revoked`,
		scope.RelayID, scope.GenerationID, next.SenderID, next.SenderDeviceID, next.RecipientID, next.RecipientDeviceID,
		next.SenderGrantID, next.RecipientGrantID, next.Revision, next.ExpiresAtMS, next.Revoked)
	return err
}

// Store the permission revision with each reservation. Reauthorization must
// never make an old queued reservation or old publication retry deliverable.
func storedRelayEnvelopeRoute(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key relaypolicy.DeviceEnvelopeKey) (sql.NullInt64, error) {
	var revision sql.NullInt64
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDeviceMailboxRouteTable)
	if err != nil {
		return revision, err
	}
	if !present {
		return revision, errRelayDirectRouteDenied
	}
	err = tx.QueryRowContext(ctx, `
		SELECT r.route_revision FROM main.relay_device_mailbox AS m
		LEFT JOIN main.relay_device_mailbox_route_revision AS r
		 USING (relay_id,generation_id,sender_id,sender_device_id,envelope_id)
		WHERE m.relay_id=? AND m.generation_id=? AND m.sender_id=? AND m.sender_device_id=? AND m.envelope_id=?`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID).Scan(&revision)
	return revision, err
}

func bindRelayEnvelopeRoute(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key relaypolicy.DeviceEnvelopeKey, revision int64) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO main.relay_device_mailbox_route_revision
		 (relay_id,generation_id,sender_id,sender_device_id,envelope_id,route_revision)
		 VALUES (?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, key.SenderID, key.SenderDeviceID, key.EnvelopeID, revision)
	return err
}

// A device removed from a signed roster cannot reactivate previously queued
// traffic by rejoining the roster. Revocation is part of the same authority
// mutation as the new roster, not a separate cleanup job.
func revokeRemovedRelayDeviceRoutes(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	profileID string, previous, current []relayRosterDevice) error {
	present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectRoutePermissionTable)
	if err != nil || !present {
		return err
	}
	active := make(map[string]bool, len(current))
	for _, device := range current {
		active[device.DeviceID] = true
	}
	for _, device := range previous {
		if active[device.DeviceID] {
			continue
		}
		for _, direction := range []string{"sender", "recipient"} {
			if _, err := tx.ExecContext(ctx, `
				UPDATE main.relay_direct_route_permissions SET revision=revision+1, revoked=1
				WHERE relay_id=? AND generation_id=? AND `+direction+`_id=? AND `+direction+`_device_id=?
				  AND revoked=0`, scope.RelayID, scope.GenerationID, profileID, device.DeviceID); err != nil {
				return err
			}
		}
	}
	return nil
}
