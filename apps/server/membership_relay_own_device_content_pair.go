package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayOwnDeviceContentPurpose = "content-transfer"

// The existing mailbox journal stores one own-device namespace. Disjoint
// route revisions fence old and new transport scopes even while a recipient
// scans packets from both purposes in the same bounded inbox page.
const relayOwnDeviceContentRevisionFloor = relaypolicy.OwnDeviceContentRevisionFloor

var errRelayOwnDeviceContentPairChanged = errors.New("Relay own-device content pair changed")

func relayOwnDeviceContentDigest(terms relayPermanentOwnDeviceTerms, scope relaypolicy.FriendCodeScope) (string, error) {
	if terms.category != relayOwnDeviceContentPurpose || !terms.pair.valid() ||
		!validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		!validHexID(terms.rosterHead, 64) || !validHexID(terms.nonce, 64) ||
		len(terms.grant) == 0 || len(terms.grant) > 128 ||
		terms.confirmUntilMS <= 0 || terms.confirmUntilMS > terms.expiresMS ||
		terms.expiresMS > relayHostSafeInteger || !validPermanentOwnDeviceRevisions(terms.revisions) ||
		terms.revisions[0] < relayOwnDeviceContentRevisionFloor ||
		terms.revisions[1] < relayOwnDeviceContentRevisionFloor {
		return "", errRelayDirectRouteDenied
	}
	return relayDirectConsentDigest("pawtalk-permanent-own-device-content-transfer-v1", scope.RelayID,
		scope.GenerationID, terms.pair.profile, terms.pair.devices[0], terms.pair.devices[1], terms.category,
		terms.rosterHead, terms.grant, terms.nonce, strconv.FormatInt(terms.revisions[0], 10),
		strconv.FormatInt(terms.revisions[1], 10), strconv.FormatInt(terms.expiresMS, 10),
		strconv.FormatInt(terms.confirmUntilMS, 10))
}

func relayOwnDeviceContentConfirmationFrame(digest, device string) ([]byte, error) {
	if !validHexID(digest, 64) || !validHexID(device, 64) {
		return nil, errRelayDirectRouteDenied
	}
	return signatureFrame("pawtalk-permanent-own-device-content-confirm-v1", digest, device)
}

type relayOwnDeviceContentPair struct {
	permissions                             [2]relayOwnDevicePermission
	digest, issueOperation, revokeOperation string
}

// The content lane never consults the legacy shared-unpin ledger. Both exact
// directions must carry the same Host-authorized proof and current roster.
func readRelayOwnDeviceContentPair(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	key relayPermanentOwnDevicePairKey) (relayOwnDeviceContentPair, error) {
	var result relayOwnDeviceContentPair
	if !key.valid() {
		return result, errRelayDirectRouteDenied
	}
	for direction := range result.permissions {
		permission := relayOwnDevicePermission{ProfileID: key.profile, SenderDevice: key.devices[direction],
			RecipientDevice: key.devices[1-direction], Content: true}
		var digest, issue, revoke string
		err := tx.QueryRowContext(ctx, `SELECT roster_head,grant_id,revision,expires_at_ms,revoked,
			approval_digest,issue_operation,revoke_operation FROM main.relay_own_device_content_permissions
			WHERE relay_id=? AND generation_id=? AND profile_id=? AND sender_device_id=? AND recipient_device_id=?`,
			scope.RelayID, scope.GenerationID, key.profile, permission.SenderDevice, permission.RecipientDevice).Scan(
			&permission.RosterHead, &permission.GrantID, &permission.Revision, &permission.ExpiresMS, &permission.Revoked,
			&digest, &issue, &revoke)
		if err != nil {
			return relayOwnDeviceContentPair{}, err
		}
		if !permission.validAddress() || permission.Revision <= relayOwnDeviceContentRevisionFloor ||
			!validHexID(digest, 64) || !validHexID(issue, 64) ||
			(revoke != "" && !validHexID(revoke, 64)) || permission.Revoked != (revoke != "") {
			return relayOwnDeviceContentPair{}, errRelayDirectRouteDenied
		}
		if direction == 0 {
			result.digest, result.issueOperation, result.revokeOperation = digest, issue, revoke
		} else if result.digest != digest || result.issueOperation != issue || result.revokeOperation != revoke ||
			result.permissions[0].RosterHead != permission.RosterHead || result.permissions[0].GrantID != permission.GrantID ||
			result.permissions[0].ExpiresMS != permission.ExpiresMS {
			return relayOwnDeviceContentPair{}, errRelayDirectRouteDenied
		}
		result.permissions[direction] = permission
	}
	return result, nil
}

func requireRelayPermanentOwnDeviceContentPair(ctx context.Context, tx membershipIdentityQuery,
	scope relaypolicy.FriendCodeScope, permission relayOwnDevicePermission) error {
	if !permission.Content || permission.Revision <= relayOwnDeviceContentRevisionFloor {
		return errRelayDirectRouteDenied
	}
	key := relayPermanentOwnDevicePairKey{profile: permission.ProfileID,
		devices: [2]string{permission.SenderDevice, permission.RecipientDevice}}
	if key.devices[0] > key.devices[1] {
		key.devices[0], key.devices[1] = key.devices[1], key.devices[0]
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relayOwnDeviceContentPermissionTable)
	if err != nil || !present {
		return errRelayDirectRouteDenied
	}
	pair, err := readRelayOwnDeviceContentPair(ctx, tx, scope, key)
	if errors.Is(err, sql.ErrNoRows) || err != nil || pair.revokeOperation != "" ||
		(pair.permissions[0] != permission && pair.permissions[1] != permission) {
		return errRelayDirectRouteDenied
	}
	return nil
}

func writeRelayOwnDeviceContentPermission(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	prior int64, permission relayOwnDevicePermission, digest, issue, revoke string, now time.Time) error {
	if !permission.Content || !permission.validAddress() || permission.Revision != prior+1 ||
		prior < relayOwnDeviceContentRevisionFloor ||
		!validHexID(digest, 64) || !validHexID(issue, 64) ||
		(revoke != "" && !validHexID(revoke, 64)) || permission.Revoked != (revoke != "") {
		return errRelayDirectRouteDenied
	}
	old, err := readRelayOwnDevicePermissionForPurpose(ctx, tx, scope, permission.ProfileID,
		permission.SenderDevice, permission.RecipientDevice, true)
	if errors.Is(err, sql.ErrNoRows) && prior == relayOwnDeviceContentRevisionFloor && !permission.Revoked {
		// First exact direction is created only by the two-vote Host operation.
	} else if err != nil || old.Revision != prior ||
		(old.Revoked && permission.Revoked) {
		return errRelayOwnDeviceContentPairChanged
	}
	if permission.Revoked {
		if old.RosterHead != permission.RosterHead || old.GrantID != permission.GrantID ||
			old.ExpiresMS != permission.ExpiresMS {
			return errRelayOwnDeviceContentPairChanged
		}
	} else if _, err := relayOwnDeviceRoster(ctx, tx, scope, permission, now); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_own_device_content_permissions
		(relay_id,generation_id,profile_id,sender_device_id,recipient_device_id,roster_head,grant_id,
		 revision,expires_at_ms,revoked,approval_digest,issue_operation,revoke_operation)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (relay_id,generation_id,profile_id,sender_device_id,recipient_device_id) DO UPDATE SET
		roster_head=excluded.roster_head,grant_id=excluded.grant_id,revision=excluded.revision,
		expires_at_ms=excluded.expires_at_ms,revoked=excluded.revoked,approval_digest=excluded.approval_digest,
		issue_operation=excluded.issue_operation,revoke_operation=excluded.revoke_operation`,
		scope.RelayID, scope.GenerationID, permission.ProfileID, permission.SenderDevice, permission.RecipientDevice,
		permission.RosterHead, permission.GrantID, permission.Revision, permission.ExpiresMS, permission.Revoked,
		digest, issue, revoke)
	return err
}

func issueRelayOwnDeviceContentPair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	now time.Time, terms relayPermanentOwnDeviceTerms, confirmations [2]string, operation string) (relayPermanentOwnDeviceApproval, error) {
	digest, err := relayOwnDeviceContentDigest(terms, scope)
	clock := now.UnixMilli()
	if err != nil || !validHexID(operation, 64) || terms.confirmUntilMS <= clock ||
		terms.confirmUntilMS-clock > relayPermanentOwnDeviceConfirmationTTL.Milliseconds() {
		return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		return relayPermanentOwnDeviceApproval{}, err
	}
	for i, device := range terms.pair.devices {
		legacy, legacyErr := readRelayOwnDevicePermission(ctx, tx, scope, terms.pair.profile, device,
			terms.pair.devices[1-i])
		if legacyErr == nil && legacy.Revision >= relayOwnDeviceContentRevisionFloor {
			return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
		}
		if legacyErr != nil && !errors.Is(legacyErr, sql.ErrNoRows) {
			return relayPermanentOwnDeviceApproval{}, legacyErr
		}
	}
	prior, err := readRelayOwnDeviceContentPair(ctx, tx, scope, terms.pair)
	if err == nil {
		if prior.permissions[0].Revision != terms.revisions[0] || prior.permissions[1].Revision != terms.revisions[1] ||
			(prior.revokeOperation == "" && prior.permissions[0].ExpiresMS > clock) {
			return relayPermanentOwnDeviceApproval{}, errRelayOwnDeviceContentPairChanged
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return relayPermanentOwnDeviceApproval{}, err
	}
	approval := relayPermanentOwnDeviceApproval{digest: digest, issueOperation: operation, rosterHead: terms.rosterHead,
		grant: terms.grant, expiresMS: terms.expiresMS,
		revisions: [2]int64{terms.revisions[0] + 1, terms.revisions[1] + 1}}
	permissions := [2]relayOwnDevicePermission{}
	for i, device := range terms.pair.devices {
		permissions[i] = approval.permission(terms.pair, i)
		permissions[i].Content = true
		frame, frameErr := relayOwnDeviceContentConfirmationFrame(digest, device)
		roster, rosterErr := relayOwnDeviceRoster(ctx, tx, scope, permissions[i], now)
		var deviceKey string
		if rosterErr == nil {
			deviceKey = relayRosterDeviceKey(roster.Record, device)
		}
		key, keyErr := decodeFixed(deviceKey, ed25519.PublicKeySize)
		signature, signatureErr := decodeFixed(confirmations[i], ed25519.SignatureSize)
		if frameErr != nil || rosterErr != nil || keyErr != nil || signatureErr != nil ||
			!ed25519.Verify(key, frame, signature) {
			return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
		}
	}
	for i := range permissions {
		if err := writeRelayOwnDeviceContentPermission(ctx, tx, scope, terms.revisions[i], permissions[i],
			digest, operation, "", now); err != nil {
			return relayPermanentOwnDeviceApproval{}, err
		}
	}
	return approval, nil
}

func revokeRelayOwnDeviceContentPair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key relayPermanentOwnDevicePairKey, previous [2]int64, digest, operation string, now time.Time) (relayPermanentOwnDeviceApproval, error) {
	if !key.valid() || !validPermanentOwnDeviceRevisions(previous) || !validHexID(digest, 64) || !validHexID(operation, 64) {
		return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
	}
	pair, err := readRelayOwnDeviceContentPair(ctx, tx, scope, key)
	if err != nil || pair.digest != digest || pair.revokeOperation != "" ||
		pair.permissions[0].Revision != previous[0] || pair.permissions[1].Revision != previous[1] {
		return relayPermanentOwnDeviceApproval{}, errRelayOwnDeviceContentPairChanged
	}
	for i, permission := range pair.permissions {
		permission.Revision++
		permission.Revoked = true
		if err := writeRelayOwnDeviceContentPermission(ctx, tx, scope, previous[i], permission,
			pair.digest, pair.issueOperation, operation, now); err != nil {
			return relayPermanentOwnDeviceApproval{}, err
		}
	}
	return relayPermanentOwnDeviceApproval{digest: pair.digest, issueOperation: pair.issueOperation,
		revokeOperation: operation, revisions: [2]int64{previous[0] + 1, previous[1] + 1},
		rosterHead: pair.permissions[0].RosterHead, grant: pair.permissions[0].GrantID,
		expiresMS: pair.permissions[0].ExpiresMS}, nil
}
