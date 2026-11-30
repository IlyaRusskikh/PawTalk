package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"
)

const ProfileBanTable = "relay_admission_profile_bans"

var (
	ErrRelayProfileBanned     = errors.New("profile cannot obtain Relay admission")
	ErrRelayProfileBanChanged = errors.New("Relay profile ban revision changed")
)

type ProfileBan struct {
	Revision int64
	Banned   bool
}

func EnsureProfileBanSchema(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_admission_profile_bans (
		profile_id TEXT PRIMARY KEY NOT NULL,
		banned INTEGER NOT NULL CHECK (banned IN (0,1)),
		revision INTEGER NOT NULL CHECK (revision > 0),
		changed_at_ms INTEGER NOT NULL CHECK (changed_at_ms > 0)
	) STRICT`)
	return err
}

func ReadProfileBan(ctx context.Context, tx *sql.Tx, profile string) (ProfileBan, error) {
	var current ProfileBan
	if tx == nil || !validGrantID(profile) {
		return current, ErrInvalidGrant
	}
	err := tx.QueryRowContext(ctx, `SELECT revision,banned FROM main.relay_admission_profile_bans WHERE profile_id=?`,
		profile).Scan(&current.Revision, &current.Banned)
	if errors.Is(err, sql.ErrNoRows) {
		return ProfileBan{}, nil
	}
	return current, err
}

// SetProfileBan changes only Relay authority. Revoking the target's complete
// grant lineages leaves the Community bindings and independent grants of
// other profiles intact. Lifting a ban does not undo any revocation.
func SetProfileBan(ctx context.Context, tx *sql.Tx, now time.Time, profile string, expected int64,
	banned bool) (ProfileBan, []string, error) {
	nowMS := now.UnixMilli()
	if nowMS <= 0 || expected < 0 || expected == math.MaxInt64 {
		return ProfileBan{}, nil, ErrInvalidRevocation
	}
	current, err := ReadProfileBan(ctx, tx, profile)
	if err != nil {
		return ProfileBan{}, nil, err
	}
	if current.Revision != expected {
		return ProfileBan{}, nil, ErrRelayProfileBanChanged
	}
	if current.Banned == banned {
		return current, nil, nil
	}
	next := ProfileBan{Revision: expected + 1, Banned: banned}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO main.relay_admission_profile_bans(profile_id,banned,revision,changed_at_ms) VALUES(?,?,?,?)
		ON CONFLICT(profile_id) DO UPDATE SET banned=excluded.banned,revision=excluded.revision,changed_at_ms=excluded.changed_at_ms`,
		profile, banned, next.Revision, nowMS); err != nil {
		return ProfileBan{}, nil, err
	}
	if !banned {
		return next, nil, nil
	}
	rows, err := tx.QueryContext(ctx, `WITH RECURSIVE revoked_grants(grant_id) AS (
		SELECT grant_id FROM main.relay_admission_grants WHERE profile_id=:key
		UNION
		SELECT g.grant_id FROM main.relay_admission_grants g JOIN revoked_grants p ON g.parent_grant_id=p.grant_id
	)
	UPDATE main.relay_admission_grants SET revoked_at_ms=:now_ms
	WHERE revoked_at_ms IS NULL AND grant_id IN (SELECT grant_id FROM revoked_grants)
	RETURNING grant_id`, sql.Named("key", profile), sql.Named("now_ms", nowMS))
	if err != nil {
		return ProfileBan{}, nil, err
	}
	defer rows.Close()
	var revoked []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return ProfileBan{}, nil, err
		}
		revoked = append(revoked, id)
	}
	return next, revoked, rows.Err()
}
