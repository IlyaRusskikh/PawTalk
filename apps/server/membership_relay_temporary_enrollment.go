package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayTemporaryEnrollmentTable = "relay_temporary_device_enrollment"

const relayTemporaryEnrollmentSchema = `CREATE TABLE IF NOT EXISTS main.relay_temporary_device_enrollment (
    relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, profile_id TEXT NOT NULL, device_id TEXT NOT NULL,
    server_id TEXT NOT NULL, cutover_digest TEXT NOT NULL, anchor_digest TEXT NOT NULL,
    community_profile_id TEXT NOT NULL, community_device_id TEXT NOT NULL,
    grant_id TEXT NOT NULL, roster_head TEXT NOT NULL, revision INTEGER NOT NULL,
    recorded_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (relay_id, generation_id, profile_id, device_id)
) STRICT, WITHOUT ROWID`

type relayTemporaryEnrollment struct {
	ProfileID, DeviceID, ServerID, CutoverDigest, AnchorDigest string
	CommunityProfileID, CommunityDeviceID, GrantID, RosterHead string
	Revision, RecordedMS, ExpiresMS                            int64
}

func loadRelayTemporaryEnrollment(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, profileID, deviceID string) (relayTemporaryEnrollment, error) {
	row := relayTemporaryEnrollment{ProfileID: profileID, DeviceID: deviceID}
	err := tx.QueryRowContext(ctx, `SELECT server_id,cutover_digest,anchor_digest,community_profile_id,community_device_id,
		grant_id,roster_head,revision,recorded_at_ms,expires_at_ms FROM main.relay_temporary_device_enrollment
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=?`, scope.RelayID, scope.GenerationID, profileID, deviceID).
		Scan(&row.ServerID, &row.CutoverDigest, &row.AnchorDigest, &row.CommunityProfileID, &row.CommunityDeviceID,
			&row.GrantID, &row.RosterHead, &row.Revision, &row.RecordedMS, &row.ExpiresMS)
	return row, err
}

// Only the already verified Community enrollment writer can call this. A
// reused profile grant can add a new, independently verified device witness.
func rememberRelayTemporaryEnrollment(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	room protectedSelfhostReady, intent relayEnrollmentIntent, grant relayProtectedEnrollmentGrant, rosterExpiresMS int64,
	recorded time.Time, maxProfiles int) (bool, error) {
	if room.ServerID != intent.ServerID || room.CutoverDigest != intent.CutoverDigest || !validHexID(room.AnchorDigest, 64) ||
		!intent.valid() || intent.CommunityAPI != 3 || maxProfiles <= 0 {
		return false, errRelayEnrollmentDenied
	}
	next := relayTemporaryEnrollment{ProfileID: intent.FriendsProfileID, DeviceID: intent.FriendsDeviceID,
		ServerID: room.ServerID, CutoverDigest: room.CutoverDigest, AnchorDigest: room.AnchorDigest,
		CommunityProfileID: intent.CommunityProfileID, CommunityDeviceID: intent.CommunityDeviceID,
		GrantID: grant.GrantID, RosterHead: intent.FriendsRosterHead, Revision: 1, RecordedMS: recorded.UnixMilli(),
		ExpiresMS: min(grant.ExpiresAtMS, rosterExpiresMS)}
	if next.GrantID == "" || next.RecordedMS <= 0 || next.ExpiresMS <= next.RecordedMS || next.ExpiresMS > relayHostSafeInteger {
		return false, errRelayEnrollmentDenied
	}
	if _, err := tx.ExecContext(ctx, relayTemporaryEnrollmentSchema); err != nil {
		return false, err
	}
	prior, err := loadRelayTemporaryEnrollment(ctx, tx, scope, next.ProfileID, next.DeviceID)
	if err == nil {
		if prior.RecordedMS > next.RecordedMS || prior.Revision <= 0 || prior.Revision >= relayHostSafeInteger ||
			prior.ServerID != next.ServerID || prior.CutoverDigest != next.CutoverDigest || prior.AnchorDigest != next.AnchorDigest {
			return false, errRelayEnrollmentDenied
		}
		if prior.CommunityProfileID == next.CommunityProfileID && prior.CommunityDeviceID == next.CommunityDeviceID &&
			prior.GrantID == next.GrantID && prior.RosterHead == next.RosterHead && prior.ExpiresMS == next.ExpiresMS {
			return false, nil
		}
		next.Revision = prior.Revision + 1
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	// Each profile can have at most ten signed devices. Keep an upper bound
	// even when devices are repeatedly added and withdrawn during one room.
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_temporary_device_enrollment
		(relay_id,generation_id,profile_id,device_id,server_id,cutover_digest,anchor_digest,community_profile_id,community_device_id,
		 grant_id,roster_head,revision,recorded_at_ms,expires_at_ms)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE ? > 1 OR (SELECT count(*) FROM main.relay_temporary_device_enrollment
		 WHERE relay_id=? AND generation_id=?) < ?
		ON CONFLICT(relay_id,generation_id,profile_id,device_id) DO UPDATE SET
		 community_profile_id=excluded.community_profile_id,community_device_id=excluded.community_device_id,
		 grant_id=excluded.grant_id,roster_head=excluded.roster_head,revision=excluded.revision,
		 recorded_at_ms=excluded.recorded_at_ms,expires_at_ms=excluded.expires_at_ms`,
		scope.RelayID, scope.GenerationID, next.ProfileID, next.DeviceID, next.ServerID, next.CutoverDigest, next.AnchorDigest,
		next.CommunityProfileID, next.CommunityDeviceID, next.GrantID, next.RosterHead, next.Revision, next.RecordedMS, next.ExpiresMS,
		next.Revision, scope.RelayID, scope.GenerationID, maxProfiles*10)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		// A witness ceiling does not revoke or fail ordinary Community enrollment.
		return false, nil
	}
	return count == 1, err
}

// A caller must already hold the exact room's Host authority and transaction.
// The witness is evidence of prior independent enrollment, while the live
// Community and Paw rosters independently decide whether it can still be used.
func (store *membershipStore) requireRelayTemporaryEnrollment(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	actor relayDirectRoutePairParticipant, now time.Time) (relayTemporaryEnrollment, error) {
	room := store.temporaryRelayActivation
	if room == nil || room.Binding != store.protectedBinding || tx == nil {
		return relayTemporaryEnrollment{}, errRelayEnrollmentDenied
	}
	witness, err := loadRelayTemporaryEnrollment(ctx, tx, scope, actor.Device.ProfileID, actor.Device.DeviceID)
	if err != nil || room.ServerID != witness.ServerID || room.CutoverDigest != witness.CutoverDigest || room.AnchorDigest != witness.AnchorDigest ||
		witness.GrantID != actor.GrantID || witness.RosterHead != actor.RosterHead || witness.Revision <= 0 ||
		witness.Revision > relayHostSafeInteger || witness.RecordedMS <= 0 || witness.RecordedMS > now.UnixMilli() || witness.ExpiresMS <= now.UnixMilli() {
		return relayTemporaryEnrollment{}, errRelayEnrollmentDenied
	}
	member, _, err := store.resolveRuntimeDevice(ctx, tx, witness.CommunityDeviceID)
	if err != nil || member.ProfileID != witness.CommunityProfileID || member.EffectiveProfileID != member.ProfileID ||
		member.DeviceID != witness.CommunityDeviceID {
		return relayTemporaryEnrollment{}, errRelayEnrollmentDenied
	}
	if _, err := verifiedProtectedPrincipal(ctx, tx, member, true); err != nil {
		return relayTemporaryEnrollment{}, errRelayEnrollmentDenied
	}
	grant, err := readProtectedRelayEnrollmentGrant(ctx, tx, relayEnrollmentIntent{CommunityAPI: 3,
		CommunityProfileID: witness.CommunityProfileID, FriendsProfileID: witness.ProfileID, GrantExpiresAt: relayHostSafeInteger}, now)
	if err != nil || grant.GrantID != witness.GrantID || grant.ExpiresAtMS < witness.ExpiresMS {
		return relayTemporaryEnrollment{}, errRelayEnrollmentDenied
	}
	roster, err := loadRelayRoster(ctx, tx, scope, witness.ProfileID)
	if err != nil || roster.quarantined || roster.head != witness.RosterHead || roster.proof.Record.ExpiresMS < witness.ExpiresMS ||
		relayRosterDeviceKey(roster.proof.Record, witness.DeviceID) == "" {
		return relayTemporaryEnrollment{}, errRelayEnrollmentDenied
	}
	return witness, nil
}
