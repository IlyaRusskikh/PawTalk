package main

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayInvitationTable = "relay_admission_invitations"

var errRelayInvitationDenied = errors.New("Relay invitation unavailable")
var errRelayInvitationChanged = errors.New("Relay invitation changed")
var errRelayInvitationCapacity = errors.New("Relay invitation history or issuer budget reached")

// Only a qualified launch may provide limits. Terminal records are retained
// until generation reset so a replay cannot recreate the same authority.
type relayInvitationPolicy struct {
	maxStored, maxOutstandingPerIssuer int
	maxLifetime, maxRosterWindow       time.Duration
	rates                              relayRequestRateLimits
}

func (policy relayInvitationPolicy) valid(maxRows int) bool {
	return policy.maxStored > 0 && policy.maxStored <= maxRows &&
		policy.maxOutstandingPerIssuer > 0 && policy.maxOutstandingPerIssuer <= policy.maxStored &&
		policy.maxLifetime >= time.Millisecond && policy.maxRosterWindow >= time.Millisecond &&
		policy.rates.authTotal > 0 && policy.rates.authIP > 0 && policy.rates.contactTotal > 0 &&
		policy.rates.newProfile > 0 && policy.rates.newDevice > 0
}

type relayInvitationState uint8

const (
	relayInvitationPending relayInvitationState = iota
	relayInvitationRedeemed
	relayInvitationRevoked
)

type relayInvitation struct {
	ID             string               `json:"inviteId"`
	ProfileID      string               `json:"profileId"`
	ExpiresMS      int64                `json:"expiresAtMs"`
	GrantExpiresMS int64                `json:"grantExpiresAtMs"`
	State          relayInvitationState `json:"state"`
}

type relayInvitationRecord struct {
	relayInvitation
	digest         string
	issuer         relaypolicy.RelayOperatorBinding
	issuerRevision int64
	redeemedDevice string
}

func ensureRelayInvitations(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_admission_invitations (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, invite_id TEXT NOT NULL, token_digest TEXT NOT NULL,
		profile_id TEXT NOT NULL, expires_ms INTEGER NOT NULL, grant_expires_ms INTEGER NOT NULL,
		issuer_cutover TEXT NOT NULL, issuer_original TEXT NOT NULL, issuer_effective TEXT NOT NULL,
		issuer_device TEXT NOT NULL, issuer_revision INTEGER NOT NULL,
		state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 2), redeemed_device TEXT NOT NULL DEFAULT '',
		CHECK((state=1)=(redeemed_device!='')),
		PRIMARY KEY(relay_id,generation_id,invite_id), UNIQUE(relay_id,generation_id,token_digest)
	) STRICT`)
	return err
}

func readRelayInvitation(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, id string) (relayInvitationRecord, error) {
	record := relayInvitationRecord{relayInvitation: relayInvitation{ID: id}, issuer: relaypolicy.RelayOperatorBinding{Room: scope}}
	err := tx.QueryRowContext(ctx, `SELECT token_digest,profile_id,expires_ms,grant_expires_ms,issuer_cutover,issuer_original,
		issuer_effective,issuer_device,issuer_revision,state,redeemed_device FROM main.relay_admission_invitations
		WHERE relay_id=? AND generation_id=? AND invite_id=?`, scope.RelayID, scope.GenerationID, id).
		Scan(&record.digest, &record.ProfileID, &record.ExpiresMS, &record.GrantExpiresMS, &record.issuer.CutoverDigest,
			&record.issuer.OriginalProfileID, &record.issuer.EffectiveProfileID, &record.issuer.DeviceID, &record.issuerRevision,
			&record.State, &record.redeemedDevice)
	return record, err
}

func createRelayInvitation(ctx context.Context, tx *sql.Tx, policy relayInvitationPolicy, record relayInvitationRecord, now int64) error {
	scope := record.issuer.Room
	var count, outstanding int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COUNT(CASE WHEN i.issuer_effective=? AND
			((i.state=0 AND i.expires_ms>?) OR (i.state=1 AND g.revoked_at_ms IS NULL AND g.expires_at_ms>?))
			THEN 1 END) FROM main.relay_admission_invitations i
		LEFT JOIN main.relay_admission_grants g ON g.grant_id=i.invite_id AND g.profile_id=i.profile_id
		WHERE i.relay_id=? AND i.generation_id=?`,
		record.issuer.EffectiveProfileID, now, now, scope.RelayID, scope.GenerationID).Scan(&count, &outstanding); err != nil {
		return err
	}
	if count >= policy.maxStored || outstanding >= policy.maxOutstandingPerIssuer {
		return errRelayInvitationCapacity
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO main.relay_admission_invitations (relay_id,generation_id,invite_id,token_digest,
		profile_id,expires_ms,grant_expires_ms,issuer_cutover,issuer_original,issuer_effective,issuer_device,issuer_revision,state)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)
		ON CONFLICT DO NOTHING`, scope.RelayID, scope.GenerationID, record.ID, record.digest, record.ProfileID,
		record.ExpiresMS, record.GrantExpiresMS, record.issuer.CutoverDigest, record.issuer.OriginalProfileID,
		record.issuer.EffectiveProfileID, record.issuer.DeviceID, record.issuerRevision)
	return relayInvitationChangedUnlessOne(result, err)
}

func finishRelayInvitation(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope, id string,
	state relayInvitationState, device string) error {
	result, err := tx.ExecContext(ctx, `UPDATE main.relay_admission_invitations SET state=?,redeemed_device=?
		WHERE relay_id=? AND generation_id=? AND invite_id=? AND state=0`, state, device, scope.RelayID, scope.GenerationID, id)
	return relayInvitationChangedUnlessOne(result, err)
}

func relayInvitationChangedUnlessOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return errRelayInvitationChanged
	}
	return err
}
