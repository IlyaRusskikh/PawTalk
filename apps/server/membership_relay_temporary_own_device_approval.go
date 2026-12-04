package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayTemporaryOwnDeviceApprovalTable = "relay_temporary_own_device_approvals"
const maxTemporaryOwnDeviceApprovals = 128
const relayTemporaryOwnDeviceApprovalSchema = `CREATE TABLE IF NOT EXISTS main.relay_temporary_own_device_approvals (
	relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, profile_id TEXT NOT NULL, first_device TEXT NOT NULL,
	second_device TEXT NOT NULL, digest TEXT NOT NULL, first_witness INTEGER NOT NULL, second_witness INTEGER NOT NULL,
	first_revision INTEGER NOT NULL, second_revision INTEGER NOT NULL, revoked INTEGER NOT NULL,
	PRIMARY KEY (relay_id, generation_id, profile_id, first_device, second_device)
) STRICT, WITHOUT ROWID`

type relayTemporaryOwnDeviceApproval struct {
	digest    string
	witnesses [2]int64
	revisions [2]int64
	revoked   bool
}

func readTemporaryOwnDeviceApproval(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key [3]string,
) (relayTemporaryOwnDeviceApproval, error) {
	var approval relayTemporaryOwnDeviceApproval
	present, err := relayResetTableExists(ctx, tx, relayTemporaryOwnDeviceApprovalTable)
	if err != nil {
		return approval, err
	}
	if !present {
		return approval, sql.ErrNoRows
	}
	err = tx.QueryRowContext(ctx, `SELECT digest,first_witness,second_witness,first_revision,second_revision,revoked
		FROM main.relay_temporary_own_device_approvals WHERE relay_id=? AND generation_id=? AND profile_id=? AND
		first_device=? AND second_device=?`, scope.RelayID, scope.GenerationID, key[0], key[1], key[2]).Scan(
		&approval.digest, &approval.witnesses[0], &approval.witnesses[1], &approval.revisions[0], &approval.revisions[1], &approval.revoked)
	return approval, err
}

func writeTemporaryOwnDeviceApproval(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key [3]string, approval relayTemporaryOwnDeviceApproval,
) error {
	if _, err := tx.ExecContext(ctx, relayTemporaryOwnDeviceApprovalSchema); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_temporary_own_device_approvals
		(relay_id,generation_id,profile_id,first_device,second_device,digest,first_witness,second_witness,first_revision,second_revision,revoked)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (relay_id,generation_id,profile_id,first_device,second_device) DO UPDATE SET
		digest=excluded.digest,first_witness=excluded.first_witness,second_witness=excluded.second_witness,
		first_revision=excluded.first_revision,second_revision=excluded.second_revision,revoked=excluded.revoked`,
		scope.RelayID, scope.GenerationID, key[0], key[1], key[2], approval.digest,
		approval.witnesses[0], approval.witnesses[1], approval.revisions[0], approval.revisions[1], approval.revoked)
	return err
}

func readTemporaryOwnDeviceWitnesses(ctx context.Context, tx *sql.Tx, store *membershipStore, scope relaypolicy.FriendCodeScope,
	key [3]string, grantID, rosterHead string, now time.Time,
) ([2]relayTemporaryEnrollment, error) {
	var witnesses [2]relayTemporaryEnrollment
	if store == nil || store.temporaryRelayActivation == nil {
		return witnesses, errRelayDirectRouteDenied
	}
	for i := range witnesses {
		actor := relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{ProfileID: key[0], DeviceID: key[i+1]},
			GrantID: grantID, RosterHead: rosterHead}
		witness, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, actor, now)
		if err != nil {
			return witnesses, err
		}
		witnesses[i] = witness
	}
	if witnesses[0].CommunityDeviceID == witnesses[1].CommunityDeviceID {
		return witnesses, errRelayDirectRouteDenied
	}
	return witnesses, nil
}

func readTemporaryOwnDevicePermissions(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	key [3]string,
) ([2]relayOwnDevicePermission, error) {
	var directions [2]relayOwnDevicePermission
	for i := range directions {
		permission, err := readRelayOwnDevicePermission(ctx, tx, scope, key[0], key[i+1], key[2-i])
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil || !permission.validAddress() {
			return directions, errRelayDirectRouteDenied
		}
		directions[i] = permission
	}
	return directions, nil
}

func readTemporaryOwnDeviceConsentTerms(ctx context.Context, tx *sql.Tx, store *membershipStore, scope relaypolicy.FriendCodeScope,
	actor relayDirectRoutePairParticipant, peer string, now time.Time,
) (temporaryOwnDeviceConsentOffer, error) {
	key, _, ok := temporaryOwnDeviceConsentKey(actor.Device.ProfileID, actor.Device.DeviceID, peer)
	if !ok {
		return temporaryOwnDeviceConsentOffer{}, errRelayDirectRouteDenied
	}
	witnesses, err := readTemporaryOwnDeviceWitnesses(ctx, tx, store, scope, key, actor.GrantID, actor.RosterHead, now)
	if err != nil {
		return temporaryOwnDeviceConsentOffer{}, errRelayDirectRouteDenied
	}
	directions, err := readTemporaryOwnDevicePermissions(ctx, tx, scope, key)
	if err != nil {
		return temporaryOwnDeviceConsentOffer{}, err
	}
	terms := temporaryOwnDeviceConsentOffer{
		RelayID: scope.RelayID, GenerationID: scope.GenerationID, ProfileID: key[0], DeviceIDs: [2]string{key[1], key[2]},
		RosterHead: actor.RosterHead, WitnessRevisions: [2]int64{witnesses[0].Revision, witnesses[1].Revision},
		PermissionRevisions: [2]int64{directions[0].Revision, directions[1].Revision},
		PermissionExpiresMS: min(witnesses[0].ExpiresMS, witnesses[1].ExpiresMS),
	}
	return terms, nil
}

func sameTemporaryOwnDeviceTerms(offer, current temporaryOwnDeviceConsentOffer) bool {
	current.Nonce, current.Digest, current.ChallengeExpiresAtMS = offer.Nonce, offer.Digest, offer.ChallengeExpiresAtMS
	return offer == current
}

func activateTemporaryOwnDevicePermissions(ctx context.Context, tx *sql.Tx, store *membershipStore, scope relaypolicy.FriendCodeScope,
	actor relayDirectRoutePairParticipant, peer string, offer temporaryOwnDeviceConsentOffer, now time.Time,
) error {
	current, err := readTemporaryOwnDeviceConsentTerms(ctx, tx, store, scope, actor, peer, now)
	if err != nil || !sameTemporaryOwnDeviceTerms(offer, current) || now.UnixMilli() >= offer.ChallengeExpiresAtMS {
		return errRelayDirectRouteDenied
	}
	key := [3]string{offer.ProfileID, offer.DeviceIDs[0], offer.DeviceIDs[1]}
	if _, err := readTemporaryOwnDeviceApproval(ctx, tx, scope, key); errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, relayTemporaryOwnDeviceApprovalSchema); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_temporary_own_device_approvals
			WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).Scan(&count); err != nil ||
			count >= maxTemporaryOwnDeviceApprovals {
			return errRelayDirectRouteDenied
		}
	} else if err != nil {
		return err
	}
	approval := relayTemporaryOwnDeviceApproval{digest: offer.Digest, witnesses: offer.WitnessRevisions}
	for i, revision := range offer.PermissionRevisions {
		approval.revisions[i] = revision + 1
		next := relayOwnDevicePermission{ProfileID: offer.ProfileID, SenderDevice: offer.DeviceIDs[i], RecipientDevice: offer.DeviceIDs[1-i],
			RosterHead: offer.RosterHead, GrantID: actor.GrantID, ExpiresMS: offer.PermissionExpiresMS, Revision: approval.revisions[i]}
		if err := writeRelayOwnDevicePermission(ctx, tx, scope, next); err != nil {
			return err
		}
	}
	return writeTemporaryOwnDeviceApproval(ctx, tx, scope, key, approval)
}

func revokeTemporaryOwnDevicePermissions(ctx context.Context, tx *sql.Tx, store *membershipStore, scope relaypolicy.FriendCodeScope,
	actor relayDirectRoutePairParticipant, peer, digest string, pending bool, now time.Time,
) error {
	key, _, ok := temporaryOwnDeviceConsentKey(actor.Device.ProfileID, actor.Device.DeviceID, peer)
	if !ok {
		return errRelayDirectRouteDenied
	}
	if _, err := store.requireRelayTemporaryEnrollment(ctx, tx, scope, actor, now); err != nil {
		return errRelayDirectRouteDenied
	}
	approval, err := readTemporaryOwnDeviceApproval(ctx, tx, scope, key)
	if pending && (errors.Is(err, sql.ErrNoRows) || (err == nil && approval.digest != digest)) {
		return errRelayDirectConsentUnchanged
	}
	if err != nil || approval.digest != digest {
		return errRelayDirectRouteDenied
	}
	if approval.revoked {
		return errRelayDirectConsentUnchanged
	}
	directions, err := readTemporaryOwnDevicePermissions(ctx, tx, scope, key)
	if err != nil {
		return err
	}
	for i, permission := range directions {
		if !permission.validAddress() || permission.Revision != approval.revisions[i] ||
			permission.Revision >= relayHostSafeInteger || permission.Revoked {
			return errRelayDirectRouteDenied
		}
		permission.Revision++
		permission.Revoked = true
		if err := writeRelayOwnDevicePermission(ctx, tx, scope, permission); err != nil {
			return err
		}
	}
	approval.revoked = true
	return writeTemporaryOwnDeviceApproval(ctx, tx, scope, key, approval)
}

// Reads require the opposite direction and both current witnesses as well
// as the exact requested direction. A roster or Community change closes both.
func relayTemporaryOwnDeviceRoster(ctx context.Context, tx *sql.Tx, store *membershipStore, scope relaypolicy.FriendCodeScope,
	permission relayOwnDevicePermission, now time.Time,
) (relayRosterProof, error) {
	key, index, ok := temporaryOwnDeviceConsentKey(permission.ProfileID, permission.SenderDevice, permission.RecipientDevice)
	if !ok || !permission.validAddress() || permission.Revoked || permission.ExpiresMS <= now.UnixMilli() {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	approval, err := readTemporaryOwnDeviceApproval(ctx, tx, scope, key)
	if err != nil || approval.revoked || !validHexID(approval.digest, 64) || approval.revisions[index] != permission.Revision {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	directions, err := readTemporaryOwnDevicePermissions(ctx, tx, scope, key)
	if err != nil || directions[index] != permission {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	opposite := directions[1-index]
	if opposite.Revoked || opposite.Revision != approval.revisions[1-index] || opposite.GrantID != permission.GrantID ||
		opposite.RosterHead != permission.RosterHead || opposite.ExpiresMS != permission.ExpiresMS {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	witnesses, err := readTemporaryOwnDeviceWitnesses(ctx, tx, store, scope, key, permission.GrantID, permission.RosterHead, now)
	if err != nil || witnesses[0].Revision != approval.witnesses[0] || witnesses[1].Revision != approval.witnesses[1] ||
		min(witnesses[0].ExpiresMS, witnesses[1].ExpiresMS) < permission.ExpiresMS {
		return relayRosterProof{}, errRelayDirectRouteDenied
	}
	roster, err := loadRelayRoster(ctx, tx, scope, permission.ProfileID)
	if err != nil {
		return relayRosterProof{}, err
	}
	return roster.proof, nil
}
