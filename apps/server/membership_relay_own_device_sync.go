package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayOwnDeviceEnvelopePrefix = relaypolicy.OwnDeviceEnvelopePrefix

func (mailbox relayDeviceMailbox) sendScope() relayRequestScope {
	if mailbox.ownDeviceRevision != 0 {
		if mailbox.ownDeviceContent {
			return relayOwnDeviceContentSend
		}
		return relayOwnDeviceSend
	}
	return relayDirectSend
}

func (mailbox relayDeviceMailbox) receiveScope() relayRequestScope {
	if mailbox.ownDeviceRevision != 0 {
		if mailbox.ownDeviceContent {
			return relayOwnDeviceContentReceive
		}
		return relayOwnDeviceReceive
	}
	return relayDirectReceive
}

type relayOwnDevicePermission struct {
	ProfileID, SenderDevice, RecipientDevice, RosterHead, GrantID string
	Revision, ExpiresMS                                           int64
	Revoked                                                       bool
	Content                                                       bool
}

func ownDeviceWireEnvelopeID(stored string) (string, bool) {
	identifier, found := strings.CutPrefix(stored, relayOwnDeviceEnvelopePrefix)
	return identifier, found && validHexID(identifier, 64)
}

func readRelayOwnDevicePermission(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	profile, sender, recipient string) (relayOwnDevicePermission, error) {
	return readRelayOwnDevicePermissionForPurpose(ctx, tx, scope, profile, sender, recipient, false)
}

func readRelayOwnDevicePermissionForPurpose(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	profile, sender, recipient string, content bool) (relayOwnDevicePermission, error) {
	permission := relayOwnDevicePermission{ProfileID: profile, SenderDevice: sender, RecipientDevice: recipient}
	permission.Content = content
	query := `
		SELECT roster_head,grant_id,revision,expires_at_ms,revoked
		FROM main.relay_own_device_permissions
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND sender_device_id=? AND recipient_device_id=?`
	if content {
		query = `SELECT roster_head,grant_id,revision,expires_at_ms,revoked
			FROM main.relay_own_device_content_permissions
			WHERE relay_id=? AND generation_id=? AND profile_id=? AND sender_device_id=? AND recipient_device_id=?`
	}
	err := tx.QueryRowContext(ctx, query, scope.RelayID, scope.GenerationID, profile, sender, recipient).
		Scan(&permission.RosterHead, &permission.GrantID, &permission.Revision, &permission.ExpiresMS, &permission.Revoked)
	return permission, err
}

func (permission relayOwnDevicePermission) validAddress() bool {
	return validHexID(permission.ProfileID, 64) && validHexID(permission.SenderDevice, 64) &&
		validHexID(permission.RecipientDevice, 64) && permission.SenderDevice != permission.RecipientDevice &&
		validHexID(permission.RosterHead, 64) && permission.GrantID != "" && permission.Revision > 0 &&
		permission.Revision <= relayHostSafeInteger && permission.ExpiresMS > 0 && permission.ExpiresMS <= relayHostSafeInteger
}

func relayOwnDeviceRoster(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	permission relayOwnDevicePermission, now time.Time) (relayRosterProof, error) {
	if !permission.validAddress() || permission.Revoked || permission.ExpiresMS <= now.UnixMilli() {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	roster, err := loadRelayRoster(ctx, tx, scope, permission.ProfileID)
	if err != nil || roster.quarantined || roster.head != permission.RosterHead || roster.proof.Record.ExpiresMS < permission.ExpiresMS {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	sender, recipient := false, false
	for _, device := range roster.proof.Record.Devices {
		sender = sender || device.DeviceID == permission.SenderDevice
		recipient = recipient || device.DeviceID == permission.RecipientDevice
	}
	var source relaypolicy.GrantSource
	if err := tx.QueryRowContext(ctx, `SELECT source FROM main.relay_admission_grants WHERE grant_id=? AND profile_id=?`,
		permission.GrantID, permission.ProfileID).Scan(&source); err != nil || source != relaypolicy.OperatorGrant || !sender || !recipient {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	expiry, err := relaypolicy.ActiveGrantExpiry(ctx, tx, now.UnixMilli(), permission.ProfileID, permission.GrantID)
	if err != nil || expiry < permission.ExpiresMS {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	return roster.proof, nil
}

func (runtime *relaySessionRuntime) ownDeviceRoster(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	permission relayOwnDevicePermission, now time.Time,
) (relayRosterProof, error) {
	if runtime != nil && runtime.store != nil && runtime.store.temporaryRelayActivation != nil {
		transaction, ok := tx.(*sql.Tx)
		if !ok {
			return relayRosterProof{}, errRelayDirectRouteDenied
		}
		return relayTemporaryOwnDeviceRoster(ctx, transaction, runtime.store, scope, permission, now)
	}
	if permission.Content {
		if err := requireRelayPermanentOwnDeviceContentPair(ctx, tx, scope, permission, now); err != nil {
			return relayRosterProof{}, err
		}
	} else if err := requireRelayPermanentOwnDevicePair(ctx, tx, scope, permission); err != nil {
		return relayRosterProof{}, err
	}
	return relayOwnDeviceRoster(ctx, tx, scope, permission, now)
}

// The protected permanent-pair operation calls this for both directions in
// one authority mutation after authenticating the operator and both devices.
// General Relay grant and roster operations never provision this lane.
func storeRelayOwnDevicePermission(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
	expected int64, permission relayOwnDevicePermission) error {
	if tx == nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		!permission.validAddress() || expected < 0 || expected >= relayHostSafeInteger || permission.Revision != expected+1 {
		return errRelayDirectRouteDenied
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		return err
	}
	prior, err := readRelayOwnDevicePermission(ctx, tx, scope, permission.ProfileID, permission.SenderDevice, permission.RecipientDevice)
	if errors.Is(err, sql.ErrNoRows) && expected == 0 && !permission.Revoked {
		// An absent permission can only receive its first approval.
	} else if err != nil || expected == 0 || prior.Revision != expected {
		return errRelayDirectRouteDenied
	}
	if permission.Revoked {
		if prior.Revoked || prior.RosterHead != permission.RosterHead || prior.GrantID != permission.GrantID ||
			prior.ExpiresMS != permission.ExpiresMS {
			return errRelayDirectRouteDenied
		}
	} else {
		if _, err := relayOwnDeviceRoster(ctx, tx, scope, permission, now); err != nil {
			return err
		}
		// One independent grant basis per profile and verified roster makes
		// the signed role unambiguous without a new session transcript.
		var otherBasis bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM main.relay_own_device_permissions
			 WHERE relay_id=? AND generation_id=? AND profile_id=? AND roster_head=? AND
			   expires_at_ms>? AND revoked=0 AND grant_id<>?)`, scope.RelayID, scope.GenerationID, permission.ProfileID,
			permission.RosterHead, now.UnixMilli(), permission.GrantID).Scan(&otherBasis); err != nil || otherBasis {
			return errRelayDirectRouteDenied
		}
	}
	return writeRelayOwnDevicePermission(ctx, tx, scope, permission)
}

func writeRelayOwnDevicePermission(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, permission relayOwnDevicePermission) error {
	if !permission.validAddress() {
		return errRelayDirectRouteDenied
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO main.relay_own_device_permissions
		 (relay_id,generation_id,profile_id,sender_device_id,recipient_device_id,roster_head,grant_id,revision,expires_at_ms,revoked)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (relay_id,generation_id,profile_id,sender_device_id,recipient_device_id)
		DO UPDATE SET roster_head=excluded.roster_head,grant_id=excluded.grant_id,revision=excluded.revision,
			expires_at_ms=excluded.expires_at_ms,revoked=excluded.revoked`,
		scope.RelayID, scope.GenerationID, permission.ProfileID, permission.SenderDevice, permission.RecipientDevice,
		permission.RosterHead, permission.GrantID, permission.Revision, permission.ExpiresMS, permission.Revoked)
	return err
}

func (runtime *relaySessionRuntime) authorizeOwnDeviceSession(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	claim relaySessionClaim, required relayRequestScope, now time.Time) (relaySessionAuthority, error) {
	if !required.ownDevice() || claim.Scopes != required {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	transaction, ok := tx.(*sql.Tx)
	if !ok {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	// The signed roster caps both columns at ten distinct devices; use the
	// same bounded candidate count before checking the current roster proof.
	query := `
		SELECT sender_device_id,recipient_device_id,grant_id,revision,expires_at_ms
		FROM main.relay_own_device_permissions
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND roster_head=? AND revoked=0 AND expires_at_ms>?
		  AND (CASE WHEN ? THEN sender_device_id ELSE recipient_device_id END)=?
		ORDER BY sender_device_id,recipient_device_id LIMIT 10`
	if required.ownDeviceContent() {
		query = `SELECT sender_device_id,recipient_device_id,grant_id,revision,expires_at_ms
			FROM main.relay_own_device_content_permissions
			WHERE relay_id=? AND generation_id=? AND profile_id=? AND roster_head=? AND revoked=0 AND expires_at_ms>?
			  AND (CASE WHEN ? THEN sender_device_id ELSE recipient_device_id END)=?
			ORDER BY sender_device_id,recipient_device_id LIMIT 10`
	}
	rows, err := transaction.QueryContext(ctx, query,
		scope.RelayID, scope.GenerationID, claim.ProfileID, claim.RosterHead, now.UnixMilli(),
		required == relayOwnDeviceSend || required == relayOwnDeviceContentSend, claim.DeviceID)
	if err != nil {
		return relaySessionAuthority{}, errRelaySessionDenied
	}
	var permissions []relayOwnDevicePermission
	for rows.Next() {
		permission := relayOwnDevicePermission{ProfileID: claim.ProfileID, RosterHead: claim.RosterHead,
			Content: required.ownDeviceContent()}
		if err := rows.Scan(&permission.SenderDevice, &permission.RecipientDevice, &permission.GrantID,
			&permission.Revision, &permission.ExpiresMS); err != nil {
			rows.Close()
			return relaySessionAuthority{}, err
		}
		permissions = append(permissions, permission)
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return relaySessionAuthority{}, err
	}
	for _, permission := range permissions {
		proof, err := runtime.ownDeviceRoster(ctx, tx, scope, permission, now)
		if err != nil {
			continue
		}
		localGrant := permission.GrantID
		if required == relayOwnDeviceContentReceive {
			reverse, reverseErr := readRelayOwnDevicePermissionForPurpose(ctx, tx, scope,
				permission.ProfileID, permission.RecipientDevice, permission.SenderDevice, true)
			if reverseErr != nil || reverse.RosterHead != permission.RosterHead || reverse.Revoked ||
				reverse.ExpiresMS != permission.ExpiresMS || reverse.Revision < relayOwnDeviceContentRevisionFloor {
				continue
			}
			localGrant = reverse.GrantID
		}
		for _, device := range proof.Record.Devices {
			if device.DeviceID == claim.DeviceID {
				key, err := decodeFixed(device.DeviceKey, ed25519.PublicKeySize)
				if err != nil {
					return relaySessionAuthority{}, errRelaySessionDenied
				}
				return relaySessionAuthority{Scope: scope, GrantID: localGrant,
					DeviceKey: [ed25519.PublicKeySize]byte(key), Allowed: required, ExpiresMS: permission.ExpiresMS}, nil
			}
		}
	}
	return relaySessionAuthority{}, errRelaySessionDenied
}

func (runtime *relaySessionRuntime) ownDeviceCredential(credential string, binding [32]byte) bool {
	token, found := strings.CutPrefix(credential, relaySessionTokenPrefix)
	secret, err := decodeFixed(token, 32)
	if !found || err != nil {
		return false
	}
	digest := sha256.Sum256(secret)
	clear(secret)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	entry, found := runtime.active[digest]
	return !runtime.closed && found && entry.Binding == binding && entry.Claim.Scopes.ownDevice()
}

func (mailbox relayDeviceMailbox) ownDeviceRoute(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	address relaypolicy.DeviceEnvelopeAddress, now time.Time) (relayDirectRouteWindow, error) {
	permission, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, scope, address.SenderID,
		address.SenderDeviceID, address.RecipientDeviceID, mailbox.ownDeviceContent)
	if err != nil || permission.Revision != mailbox.ownDeviceRevision {
		return relayDirectRouteWindow{}, errRelayDirectRouteDenied
	}
	if _, err := mailbox.gate.runtime.ownDeviceRoster(ctx, tx, scope, permission, now); err != nil {
		return relayDirectRouteWindow{}, err
	}
	recipientGrant := permission.GrantID
	if mailbox.ownDeviceContent {
		reverse, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, scope, permission.ProfileID,
			permission.RecipientDevice, permission.SenderDevice, true)
		if err != nil || reverse.Revoked || reverse.RosterHead != permission.RosterHead ||
			reverse.ExpiresMS != permission.ExpiresMS {
			return relayDirectRouteWindow{}, errRelayDirectRouteDenied
		}
		recipientGrant = reverse.GrantID
	}
	return relayDirectRouteWindow{SenderGrantID: permission.GrantID, RecipientGrantID: recipientGrant,
		ExpiresAt: time.UnixMilli(permission.ExpiresMS), Revision: permission.Revision}, nil
}
