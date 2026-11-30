package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrGrantExpiryChanged = errors.New("relay admission grant expiry changed")

type GrantExpiryChange struct {
	GrantID           string
	ExpectedExpiresAt time.Time
	ExpiresAt         time.Time
}

const editableGrantExpiry = grantLineageStart + `g.grant_id = :grant` + grantLineageEnd + `
	SELECT g.issued_at_ms, g.expires_at_ms, parent.expires_at_ms
	FROM valid_bases b JOIN relay_admission_grants g ON g.grant_id = b.base_grant_id
	LEFT JOIN relay_admission_grants parent ON parent.grant_id = g.parent_grant_id`

// ChangeGrantExpiry edits one exact live grant on the caller's authority writer
// transaction. The caller must fence the expected Host head with the mutation.
// Shortening commits the new deadline throughout dependent live lineages, so a
// later extension of the parent cannot restore the removed time.
func ChangeGrantExpiry(ctx context.Context, tx *sql.Tx, now time.Time, limits GrantLimits, change GrantExpiryChange) (bool, error) {
	nowMS, expectedMS, expiresMS := now.UnixMilli(), change.ExpectedExpiresAt.UnixMilli(), change.ExpiresAt.UnixMilli()
	if tx == nil || !validGrantID(change.GrantID) || nowMS <= 0 || expectedMS <= 0 ||
		expiresMS <= nowMS || expiresMS > 1<<53-1 {
		return false, ErrInvalidGrant
	}

	var issuedMS, currentMS int64
	var parentMS sql.NullInt64
	err := tx.QueryRowContext(ctx, editableGrantExpiry, sql.Named("grant", change.GrantID),
		sql.Named("now_ms", nowMS), sql.Named("max_depth", MaxGrantDelegationDepth)).Scan(&issuedMS, &currentMS, &parentMS)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrGrantNotFound
	}
	if err != nil {
		return false, err
	}
	if currentMS != expectedMS {
		return false, ErrGrantExpiryChanged
	}
	if expiresMS == currentMS {
		return false, nil
	}
	if parentMS.Valid && expiresMS > parentMS.Int64 {
		return false, ErrDelegationDenied
	}
	if expiresMS > currentMS {
		if limits.MaxLifetime <= 0 {
			return false, ErrInvalidGrantLimits
		}
		if time.UnixMilli(expiresMS).Sub(time.UnixMilli(issuedMS)) > limits.MaxLifetime {
			return false, ErrGrantLifetime
		}
		// Common writers enforce the parent bound at issuance and preserve it
		// on every shortening. Reject inconsistent old data before extending
		// a parent, without converting invalid descendants into active grants.
		var inconsistent bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM relay_admission_grants
			WHERE parent_grant_id=? AND revoked_at_ms IS NULL AND expires_at_ms>?)`,
			change.GrantID, currentMS).Scan(&inconsistent); err != nil {
			return false, err
		}
		if inconsistent {
			return false, ErrInvalidGrant
		}
	}

	// Scope the update to this exact branch. A separate basis for the same
	// profile is not a descendant and retains its own lifetime.
	_, err = tx.ExecContext(ctx, `WITH RECURSIVE capped(grant_id, profile_id, issued_at_ms, prior_expiry, delegation_depth) AS MATERIALIZED (
		SELECT grant_id, profile_id, issued_at_ms, expires_at_ms, delegation_depth
		FROM relay_admission_grants WHERE grant_id=:grant
		UNION
		SELECT g.grant_id, g.profile_id, g.issued_at_ms, g.expires_at_ms, g.delegation_depth
		FROM relay_admission_grants g JOIN capped p ON g.parent_grant_id=p.grant_id
		WHERE :expires < :current AND g.revoked_at_ms IS NULL AND g.expires_at_ms > :expires
		  AND g.issued_at_ms BETWEEN p.issued_at_ms AND :now
		  AND g.issuer_profile_id=p.profile_id AND g.delegation_depth<p.delegation_depth
		  AND g.expires_at_ms <= p.prior_expiry
	)
	UPDATE relay_admission_grants SET expires_at_ms=:expires
	WHERE grant_id IN (SELECT grant_id FROM capped)`,
		sql.Named("grant", change.GrantID), sql.Named("expires", expiresMS), sql.Named("current", currentMS), sql.Named("now", nowMS))
	return err == nil, err
}
