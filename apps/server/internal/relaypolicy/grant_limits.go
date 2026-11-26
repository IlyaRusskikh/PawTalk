package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrInvalidGrantLimits = errors.New("invalid relay grant limits")
	ErrGrantLifetime      = errors.New("relay grant exceeds the permitted lifetime")
	ErrProfileGrantLimit  = errors.New("relay profile grant limit reached")
	ErrIssuerGrantLimit   = errors.New("relay issuer grant limit reached")
	ErrStoredGrantLimit   = errors.New("relay grant metadata limit reached")
)

type AdmissionPolicy struct {
	Capacity Capacity
	Grants   GrantLimits
}

type GrantLimits struct {
	ActivePerProfile int
	ActivePerIssuer  int
	StoredRecords    int
	MaxLifetime      time.Duration
}

// Admission budgets apply only to adding authority. Expiry and revocation run
// independently, including when retained metadata is already over budget.
func (limits GrantLimits) check(ctx context.Context, tx *sql.Tx, now time.Time, request GrantRequest, newEnrollment bool) error {
	if limits.ActivePerProfile <= 0 || limits.ActivePerIssuer <= 0 ||
		limits.StoredRecords <= 0 || limits.MaxLifetime <= 0 {
		return ErrInvalidGrantLimits
	}
	if request.ExpiresAt.Sub(now) > limits.MaxLifetime {
		return ErrGrantLifetime
	}

	var totalRecords int
	if err := tx.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM relay_admission_grants) +
		(SELECT COUNT(*) FROM relay_community_memberships) +
		(SELECT COUNT(*) FROM relay_membership_revocations)`).Scan(&totalRecords); err != nil {
		return err
	}
	requiredRecords := 1
	if newEnrollment {
		requiredRecords++
	}
	// Retained grants and tombstones occupy the same budget. A full store
	// halts issuance until approved retention can safely release old records.
	if totalRecords > limits.StoredRecords-requiredRecords {
		return ErrStoredGrantLimit
	}

	nowMS := now.UnixMilli()
	var profileGrants int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_admission_grants
		WHERE profile_id=? AND revoked_at_ms IS NULL AND expires_at_ms>?`, request.ProfileID, nowMS).Scan(&profileGrants); err != nil {
		return err
	}
	if profileGrants >= limits.ActivePerProfile {
		return ErrProfileGrantLimit
	}
	if request.Source == DelegatedGrant {
		var issuerGrants int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_admission_grants
			WHERE issuer_profile_id=? AND revoked_at_ms IS NULL AND expires_at_ms>?`,
			request.IssuerProfileID, nowMS).Scan(&issuerGrants); err != nil {
			return err
		}
		if issuerGrants >= limits.ActivePerIssuer {
			return ErrIssuerGrantLimit
		}
	}
	return nil
}
