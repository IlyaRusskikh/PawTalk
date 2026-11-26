package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// IssueCommunityGrant records the exact Community source used to issue a relay
// grant. The caller must verify both identities, current membership and consent
// in this transaction. Each re-enrollment requires a fresh incarnation.
func IssueCommunityGrant(ctx context.Context, tx *sql.Tx, now time.Time, policy AdmissionPolicy,
	communityAPI int, communityProfile string, request GrantRequest) error {
	if (communityAPI != 2 && communityAPI != 3) || !validGrantID(communityProfile) ||
		request.Source != MembershipGrant || !request.valid(now.UnixMilli()) {
		return ErrInvalidGrant
	}

	var priorAPI int
	var priorProfile, priorRelayProfile string
	err := tx.QueryRowContext(ctx, `SELECT community_api,community_profile_id,relay_profile_id
		FROM relay_community_memberships WHERE incarnation=?`, request.MembershipIncarnation).
		Scan(&priorAPI, &priorProfile, &priorRelayProfile)
	if err == nil {
		if priorAPI != communityAPI || priorProfile != communityProfile || priorRelayProfile != request.ProfileID {
			return ErrInvalidGrant
		}
		return issueGrant(ctx, tx, now, policy, request, false)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	// Evaluate admission and write the grant before the enrollment. A policy
	// rejection changes neither table. The deferred foreign key prevents an
	// unbound grant from committing if the enrollment write itself fails.
	if err = issueGrant(ctx, tx, now, policy, request, true); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO relay_community_memberships(
		incarnation,community_api,community_profile_id,relay_profile_id
	) VALUES(?,?,?,?)`, request.MembershipIncarnation, communityAPI, communityProfile, request.ProfileID)
	return err
}

// RevokeCommunityMemberships runs in the Community departure transaction. An
// installation without relay metadata can continue handling Community changes.
// Independent operator and delegated paths remain governed by their own bases.
func RevokeCommunityMemberships(ctx context.Context, tx *sql.Tx, now time.Time,
	communityAPI int, communityProfiles []string) error {
	installed, err := communityMembershipsInstalled(ctx, tx)
	if err != nil || !installed {
		return err
	}
	for _, communityProfile := range communityProfiles {
		err := revokeCommunitySelection(ctx, tx, now, "community_api=? AND community_profile_id=? AND ended_at_ms IS NULL", communityAPI, communityProfile)
		if err != nil {
			return err
		}
	}
	return nil
}

// RetireCommunityProtocol is used on a verified Community cutover. Old
// membership bindings have no authority in the new authentication domain.
func RetireCommunityProtocol(ctx context.Context, tx *sql.Tx, now time.Time, communityAPI int) error {
	installed, err := communityMembershipsInstalled(ctx, tx)
	if err != nil || !installed {
		return err
	}
	return revokeCommunitySelection(ctx, tx, now, "community_api=? AND ended_at_ms IS NULL", communityAPI)
}

func communityMembershipsInstalled(ctx context.Context, tx *sql.Tx) (bool, error) {
	var installed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema
		WHERE type='table' AND name='relay_community_memberships')`).Scan(&installed)
	return installed, err
}

func revokeCommunitySelection(ctx context.Context, tx *sql.Tx, now time.Time, filter string, args ...any) error {
	nowMS := now.UnixMilli()
	if nowMS <= 0 {
		return ErrInvalidRevocation
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_membership_revocations (incarnation,revoked_at_ms)
		SELECT incarnation,? FROM relay_community_memberships WHERE `+filter+`
		ON CONFLICT(incarnation) DO NOTHING`, append([]any{nowMS}, args...)...); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `WITH RECURSIVE revoked_grants(grant_id) AS (
		SELECT g.grant_id FROM relay_admission_grants g JOIN relay_community_memberships m
			ON g.membership_incarnation=m.incarnation WHERE `+filter+`
		UNION
		SELECT g.grant_id FROM relay_admission_grants g JOIN revoked_grants p ON g.parent_grant_id=p.grant_id
	) UPDATE relay_admission_grants SET revoked_at_ms=?
	WHERE revoked_at_ms IS NULL AND grant_id IN (SELECT grant_id FROM revoked_grants)`,
		append(args, nowMS)...); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE relay_community_memberships SET ended_at_ms=? WHERE "+filter,
		append([]any{nowMS}, args...)...)
	return err
}
