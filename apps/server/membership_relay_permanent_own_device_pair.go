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

const relayPermanentOwnDevicePairTable = "relay_permanent_own_device_pairs"
const relayPermanentOwnDevicePairCategory = "shared-unpin"
const relayPermanentOwnDeviceConfirmationTTL = 10 * time.Minute

const relayPermanentOwnDevicePairSchema = `CREATE TABLE IF NOT EXISTS main.relay_permanent_own_device_pairs (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, profile_id TEXT NOT NULL,
	first_device TEXT NOT NULL, second_device TEXT NOT NULL, approval_digest TEXT NOT NULL,
	issue_operation TEXT NOT NULL, revoke_operation TEXT NOT NULL,
	first_revision INTEGER NOT NULL, second_revision INTEGER NOT NULL,
	roster_head TEXT NOT NULL, grant_id TEXT NOT NULL, expires_at_ms INTEGER NOT NULL,
	PRIMARY KEY (relay_id, generation_id, profile_id, first_device, second_device)
) STRICT, WITHOUT ROWID`

var errRelayPermanentOwnDevicePairChanged = errors.New("Relay own-device pair changed")

type relayPermanentOwnDevicePairKey struct {
	profile string
	devices [2]string
}

func (key relayPermanentOwnDevicePairKey) valid() bool {
	return validHexID(key.profile, 64) && validHexID(key.devices[0], 64) &&
		validHexID(key.devices[1], 64) && key.devices[0] < key.devices[1]
}

type relayPermanentOwnDeviceTerms struct {
	pair                        relayPermanentOwnDevicePairKey
	category, rosterHead, grant string
	grants                      [2]string // exact device grants for content-transfer-v2
	revisions                   [2]int64
	nonce                       string
	expiresMS, confirmUntilMS   int64
}

func (terms relayPermanentOwnDeviceTerms) digest(scope relaypolicy.FriendCodeScope) (string, error) {
	if terms.category == relayOwnDeviceContentPurpose || terms.category == relayOwnDeviceContentPurposeV2 {
		return relayOwnDeviceContentDigest(terms, scope)
	}
	if !terms.pair.valid() || terms.category != relayPermanentOwnDevicePairCategory ||
		!validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		!validHexID(terms.rosterHead, 64) || !validHexID(terms.nonce, 64) ||
		len(terms.grant) == 0 || len(terms.grant) > 128 ||
		terms.confirmUntilMS <= 0 || terms.confirmUntilMS > terms.expiresMS || terms.expiresMS > relayHostSafeInteger ||
		!validPermanentOwnDeviceRevisions(terms.revisions) ||
		terms.revisions[0] >= relayOwnDeviceContentRevisionFloor-1 ||
		terms.revisions[1] >= relayOwnDeviceContentRevisionFloor-1 {
		return "", errRelayDirectRouteDenied
	}
	return relayDirectConsentDigest("pawtalk-permanent-own-device-shared-unpin-v1", scope.RelayID, scope.GenerationID,
		terms.pair.profile, terms.pair.devices[0], terms.pair.devices[1], terms.category, terms.rosterHead, terms.grant, terms.nonce,
		strconv.FormatInt(terms.revisions[0], 10), strconv.FormatInt(terms.revisions[1], 10),
		strconv.FormatInt(terms.expiresMS, 10), strconv.FormatInt(terms.confirmUntilMS, 10))
}

func validPermanentOwnDeviceRevisions(revisions [2]int64) bool {
	return revisions[0] >= 0 && revisions[0] < relayHostSafeInteger && revisions[1] >= 0 && revisions[1] < relayHostSafeInteger
}

func relayPermanentOwnDeviceConfirmationFrame(digest, device string) ([]byte, error) {
	if !validHexID(digest, 64) || !validHexID(device, 64) {
		return nil, errRelayDirectRouteDenied
	}
	return signatureFrame("pawtalk-permanent-own-device-confirm-v1", digest, device)
}

type relayPermanentOwnDeviceApproval struct {
	digest, issueOperation, revokeOperation string
	revisions                               [2]int64
	rosterHead, grant                       string
	grants                                  [2]string
	expiresMS                               int64
}

func readRelayPermanentOwnDeviceApproval(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	key relayPermanentOwnDevicePairKey) (relayPermanentOwnDeviceApproval, error) {
	var approval relayPermanentOwnDeviceApproval
	err := tx.QueryRowContext(ctx, `SELECT approval_digest,issue_operation,revoke_operation,
		first_revision,second_revision,roster_head,grant_id,expires_at_ms
		FROM main.relay_permanent_own_device_pairs WHERE relay_id=? AND generation_id=? AND profile_id=?
		AND first_device=? AND second_device=?`, scope.RelayID, scope.GenerationID, key.profile, key.devices[0], key.devices[1]).Scan(
		&approval.digest, &approval.issueOperation, &approval.revokeOperation, &approval.revisions[0], &approval.revisions[1],
		&approval.rosterHead, &approval.grant, &approval.expiresMS)
	if err != nil {
		return approval, err
	}
	if !validHexID(approval.digest, 64) || !validHexID(approval.issueOperation, 64) ||
		(approval.revokeOperation != "" && !validHexID(approval.revokeOperation, 64)) ||
		approval.revisions[0] <= 0 || approval.revisions[1] <= 0 ||
		approval.revisions[0] > relayHostSafeInteger || approval.revisions[1] > relayHostSafeInteger ||
		!validHexID(approval.rosterHead, 64) || len(approval.grant) == 0 || len(approval.grant) > 128 ||
		approval.expiresMS <= 0 || approval.expiresMS > relayHostSafeInteger {
		return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
	}
	return approval, nil
}

func relayPermanentOwnDevicePairTablePresent(ctx context.Context, tx membershipIdentityQuery) (bool, error) {
	return relayStrictRouteTablePresent(ctx, tx, relayPermanentOwnDevicePairTable)
}

func writeRelayPermanentOwnDeviceApproval(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key relayPermanentOwnDevicePairKey, approval relayPermanentOwnDeviceApproval) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_permanent_own_device_pairs
		(relay_id,generation_id,profile_id,first_device,second_device,approval_digest,issue_operation,
		 revoke_operation,first_revision,second_revision,roster_head,grant_id,expires_at_ms)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (relay_id,generation_id,profile_id,first_device,second_device) DO UPDATE SET
		approval_digest=excluded.approval_digest,issue_operation=excluded.issue_operation,revoke_operation=excluded.revoke_operation,
		first_revision=excluded.first_revision,second_revision=excluded.second_revision,roster_head=excluded.roster_head,
		grant_id=excluded.grant_id,expires_at_ms=excluded.expires_at_ms`, scope.RelayID, scope.GenerationID, key.profile,
		key.devices[0], key.devices[1], approval.digest, approval.issueOperation, approval.revokeOperation,
		approval.revisions[0], approval.revisions[1], approval.rosterHead, approval.grant, approval.expiresMS)
	return err
}

func (approval relayPermanentOwnDeviceApproval) permission(key relayPermanentOwnDevicePairKey, direction int) relayOwnDevicePermission {
	grant := approval.grant
	if approval.grants != [2]string{} {
		grant = approval.grants[direction]
	}
	return relayOwnDevicePermission{ProfileID: key.profile, SenderDevice: key.devices[direction], RecipientDevice: key.devices[1-direction],
		RosterHead: approval.rosterHead, GrantID: grant, Revision: approval.revisions[direction],
		ExpiresMS: approval.expiresMS, Revoked: approval.revokeOperation != ""}
}

func (approval relayPermanentOwnDeviceApproval) checkDirections(ctx context.Context, tx membershipIdentityQuery,
	scope relaypolicy.FriendCodeScope, key relayPermanentOwnDevicePairKey) error {
	for direction, device := range key.devices {
		permission, err := readRelayOwnDevicePermission(ctx, tx, scope, key.profile, device, key.devices[1-direction])
		if err != nil || permission != approval.permission(key, direction) {
			return errRelayDirectRouteDenied
		}
	}
	return nil
}

func issueRelayPermanentOwnDevicePair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
	terms relayPermanentOwnDeviceTerms, confirmations [2]string, operation string) (relayPermanentOwnDeviceApproval, error) {
	digest, err := terms.digest(scope)
	clock := now.UnixMilli()
	if err != nil || !validHexID(operation, 64) || terms.confirmUntilMS <= clock ||
		terms.confirmUntilMS-clock > relayPermanentOwnDeviceConfirmationTTL.Milliseconds() {
		return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
	}
	if _, err := tx.ExecContext(ctx, relayPermanentOwnDevicePairSchema); err != nil {
		return relayPermanentOwnDeviceApproval{}, err
	}
	prior, err := readRelayPermanentOwnDeviceApproval(ctx, tx, scope, terms.pair)
	if err == nil {
		if prior.revisions != terms.revisions || (prior.revokeOperation == "" && prior.expiresMS > clock) {
			return relayPermanentOwnDeviceApproval{}, errRelayPermanentOwnDevicePairChanged
		}
		if err := prior.checkDirections(ctx, tx, scope, terms.pair); err != nil {
			return relayPermanentOwnDeviceApproval{}, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return relayPermanentOwnDeviceApproval{}, err
	}
	approval := relayPermanentOwnDeviceApproval{digest: digest, issueOperation: operation, rosterHead: terms.rosterHead,
		grant: terms.grant, expiresMS: terms.expiresMS, revisions: [2]int64{terms.revisions[0] + 1, terms.revisions[1] + 1}}
	roster, err := relayOwnDeviceRoster(ctx, tx, scope, approval.permission(terms.pair, 0), now)
	if err != nil {
		return relayPermanentOwnDeviceApproval{}, err
	}
	for direction, device := range terms.pair.devices {
		frame, err := relayPermanentOwnDeviceConfirmationFrame(digest, device)
		key, keyErr := decodeFixed(relayRosterDeviceKey(roster.Record, device), ed25519.PublicKeySize)
		signature, signatureErr := decodeFixed(confirmations[direction], ed25519.SignatureSize)
		if err != nil || keyErr != nil || signatureErr != nil || !ed25519.Verify(key, frame, signature) {
			return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
		}
	}
	for direction := range terms.pair.devices {
		if err := storeRelayOwnDevicePermission(ctx, tx, scope, now, terms.revisions[direction],
			approval.permission(terms.pair, direction)); err != nil {
			return relayPermanentOwnDeviceApproval{}, err
		}
	}
	return approval, writeRelayPermanentOwnDeviceApproval(ctx, tx, scope, terms.pair, approval)
}

func revokeRelayPermanentOwnDevicePair(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, now time.Time,
	key relayPermanentOwnDevicePairKey, previous [2]int64, digest, operation string) (relayPermanentOwnDeviceApproval, error) {
	if !key.valid() || !validPermanentOwnDeviceRevisions(previous) || !validHexID(digest, 64) || !validHexID(operation, 64) {
		return relayPermanentOwnDeviceApproval{}, errRelayDirectRouteDenied
	}
	present, err := relayPermanentOwnDevicePairTablePresent(ctx, tx)
	if err != nil || !present {
		return relayPermanentOwnDeviceApproval{}, errRelayPermanentOwnDevicePairChanged
	}
	approval, err := readRelayPermanentOwnDeviceApproval(ctx, tx, scope, key)
	if err != nil || approval.digest != digest || approval.revisions != previous || approval.revokeOperation != "" {
		return relayPermanentOwnDeviceApproval{}, errRelayPermanentOwnDevicePairChanged
	}
	if err := approval.checkDirections(ctx, tx, scope, key); err != nil {
		return relayPermanentOwnDeviceApproval{}, err
	}
	approval.revokeOperation = operation
	for direction, revision := range previous {
		approval.revisions[direction]++
		if err := storeRelayOwnDevicePermission(ctx, tx, scope, now, revision, approval.permission(key, direction)); err != nil {
			return relayPermanentOwnDeviceApproval{}, err
		}
	}
	return approval, writeRelayPermanentOwnDeviceApproval(ctx, tx, scope, key, approval)
}

// The pre-feature database has no pair ledger. Once a pair ledger is in use,
// a missing row or opposite direction cannot become a legacy authorization.
func requireRelayPermanentOwnDevicePair(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
	permission relayOwnDevicePermission) error {
	if permission.Content || permission.Revision >= relayOwnDeviceContentRevisionFloor {
		return errRelayDirectRouteDenied
	}
	present, err := relayPermanentOwnDevicePairTablePresent(ctx, tx)
	if err != nil || !present {
		return err
	}
	key := relayPermanentOwnDevicePairKey{profile: permission.ProfileID,
		devices: [2]string{permission.SenderDevice, permission.RecipientDevice}}
	index := 0
	if key.devices[0] > key.devices[1] {
		key.devices[0], key.devices[1] = key.devices[1], key.devices[0]
		index = 1
	}
	approval, err := readRelayPermanentOwnDeviceApproval(ctx, tx, scope, key)
	if err != nil || approval.revokeOperation != "" || approval.permission(key, index) != permission {
		return errRelayDirectRouteDenied
	}
	return approval.checkDirections(ctx, tx, scope, key)
}
