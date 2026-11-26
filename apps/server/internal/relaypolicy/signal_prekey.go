package relaypolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const SignalPreKeyPublicationTable = "relay_signal_prekey_publications"
const MaxSignalPreKeyProofBytes = 4096

var (
	ErrSignalPreKeyDenied   = errors.New("relay Signal prekey publication denied")
	ErrSignalPreKeyConflict = errors.New("relay Signal prekey pair conflicts with a retained identifier")
	ErrSignalPreKeyCapacity = errors.New("relay Signal prekey publication limit reached")
)

type SignalPreKeyPublication struct {
	ProfileID, DeviceID, RosterHead, GrantID string
	ECPreKeyID, PQPreKeyID                   uint32
	ExpiresAtMS                              int64
	Proof                                    string
}

func (publication SignalPreKeyPublication) valid(nowMS int64) bool {
	for _, id := range [...]string{publication.ProfileID, publication.DeviceID, publication.RosterHead} {
		if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
			return false
		}
	}
	proof := publication.Proof
	return nowMS > 0 && publication.ExpiresAtMS > nowMS && validGrantID(publication.GrantID) &&
		len(proof) >= 2 && len(proof) <= MaxSignalPreKeyProofBytes && proof[0] == '{' &&
		proof[len(proof)-1] == '}' && json.Valid([]byte(proof))
}

// RecordSignalPreKey appends a signed ordinary pair in the caller's
// serialized authority transaction. The caller verifies the proof against
// the current device roster. Retain both ordinary IDs across roster and
// grant changes and after expiry.
func RecordSignalPreKey(ctx context.Context, tx *sql.Tx, scope FriendCodeScope, now time.Time,
	publication SignalPreKeyPublication, maxTotal, maxPerDevice int) (bool, error) {
	nowMS := now.UnixMilli()
	if tx == nil || !scope.valid() || !publication.valid(nowMS) || maxTotal <= 0 || maxPerDevice <= 0 {
		return false, ErrSignalPreKeyDenied
	}
	grantExpiry, err := ActiveGrantExpiry(ctx, tx, nowMS, publication.ProfileID, publication.GrantID)
	if errors.Is(err, ErrGrantNotFound) {
		return false, ErrSignalPreKeyDenied
	}
	if err != nil {
		return false, err
	}
	if publication.ExpiresAtMS > grantExpiry {
		return false, ErrSignalPreKeyDenied
	}

	stored := SignalPreKeyPublication{ProfileID: publication.ProfileID, DeviceID: publication.DeviceID}
	err = tx.QueryRowContext(ctx, `
		SELECT roster_head, grant_id, ec_prekey_id, pq_prekey_id, expires_at_ms, proof
		FROM main.relay_signal_prekey_publications
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=?
		  AND (ec_prekey_id=? OR pq_prekey_id=?) LIMIT 1`,
		scope.RelayID, scope.GenerationID, publication.ProfileID, publication.DeviceID,
		publication.ECPreKeyID, publication.PQPreKeyID).Scan(
		&stored.RosterHead, &stored.GrantID, &stored.ECPreKeyID, &stored.PQPreKeyID, &stored.ExpiresAtMS, &stored.Proof)
	switch {
	case err == nil && stored == publication:
		return false, nil
	case err == nil:
		return false, ErrSignalPreKeyConflict
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}

	var scopeFull, deviceFull bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM main.relay_signal_prekey_publications
			WHERE relay_id=? AND generation_id=? LIMIT 1 OFFSET ?),
		       EXISTS (SELECT 1 FROM main.relay_signal_prekey_publications
			WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=? LIMIT 1 OFFSET ?)`,
		scope.RelayID, scope.GenerationID, maxTotal-1,
		scope.RelayID, scope.GenerationID, publication.ProfileID, publication.DeviceID, maxPerDevice-1).
		Scan(&scopeFull, &deviceFull)
	if err != nil {
		return false, err
	}
	if scopeFull || deviceFull {
		return false, ErrSignalPreKeyCapacity
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO main.relay_signal_prekey_publications
		(relay_id,generation_id,profile_id,device_id,roster_head,grant_id,ec_prekey_id,pq_prekey_id,expires_at_ms,proof)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, publication.ProfileID, publication.DeviceID, publication.RosterHead,
		publication.GrantID, publication.ECPreKeyID, publication.PQPreKeyID, publication.ExpiresAtMS, publication.Proof)
	return err == nil, err
}
