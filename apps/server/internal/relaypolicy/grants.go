package relaypolicy

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"time"
)

var (
	ErrUnsupportedSchema = errors.New("unsupported relay policy schema")
	ErrInvalidGrant      = errors.New("invalid relay admission grant")
	ErrGrantExists       = errors.New("relay admission grant identifier already used")
	ErrGrantNotFound     = errors.New("relay admission grant not found")
	ErrGrantAmbiguous    = errors.New("multiple active relay admission grants")
	ErrMembershipEnded   = errors.New("relay admission membership has ended")
	ErrParentInactive    = errors.New("relay admission parent grant is inactive")
	ErrDelegationDenied  = errors.New("relay admission delegation denied")
	ErrDelegationCycle   = errors.New("relay admission delegation repeats a profile")
	ErrInvalidRevocation = errors.New("invalid relay admission revocation")
)

// MaxGrantDelegationDepth bounds storage traversal. Each grant separately
// limits how many further hops it can authorize, with zero disabling delegation.
const MaxGrantDelegationDepth = 16

const ReadReceiptCapabilityTable = "relay_read_receipt_capabilities"

const relaySchemaVersion = 1

type GrantSource int

const (
	OperatorGrant GrantSource = iota + 1
	MembershipGrant
	DelegatedGrant
)

// GrantRequest stores one complete basis for admission. Independent grants
// for the same profile have separate IDs and can survive one another's loss.
type GrantRequest struct {
	ID                    string
	ProfileID             string
	Source                GrantSource
	MembershipIncarnation string // MembershipGrant only, verified by the caller in this transaction.
	ParentID              string // DelegatedGrant only, never inferred from the issuer's other grants.
	IssuerProfileID       string // DelegatedGrant only, an authenticated relay profile.
	ExpiresAt             time.Time
	DelegationDepth       int
}

// Revocation selects one exact grant or every grant tied to one verified
// Community membership incarnation, including dependent paths.
type Revocation struct {
	GrantID               string
	MembershipIncarnation string
}

//go:embed grants.sql
var grantsSchema string

// EnsureSchema installs additive relay metadata without changing the Community
// schema version. The caller owns the database transaction and its rollback.
func EnsureSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS relay_policy_schema (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		version INTEGER NOT NULL
	) STRICT`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO main.relay_policy_schema (id, version) VALUES (1, ?)", relaySchemaVersion); err != nil {
		return err
	}
	var version int
	if err := tx.QueryRowContext(ctx, "SELECT version FROM main.relay_policy_schema WHERE id = 1").Scan(&version); err != nil {
		return err
	}
	if version != relaySchemaVersion && version != 2 && version != 3 && version != 4 && version != 5 && version != 6 {
		return ErrUnsupportedSchema
	}
	if version >= 2 {
		if err := requireOpaqueFriendLedgerSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version >= 3 {
		if err := requireFriendDecisionHeadSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version >= 4 {
		if err := requireFriendDecisionSuccessorPreKeySchema(ctx, tx); err != nil {
			return err
		}
	}
	if version >= 5 {
		if err := requireDeviceMailboxV2BudgetSchema(ctx, tx); err != nil {
			return err
		}
	}
	if version >= 6 {
		var kind string
		var strict bool
		if err := tx.QueryRowContext(ctx, `SELECT type,strict FROM pragma_table_list
			WHERE schema='main' AND name=?`, FriendDecisionV7LeaseMarkerTable).Scan(&kind, &strict); err != nil || kind != "table" || !strict {
			return ErrUnsupportedSchema
		}
	}
	if _, err := tx.ExecContext(ctx, grantsSchema); err != nil {
		return err
	}
	return EnsureProfileBanSchema(ctx, tx)
}

func validGrantID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '-' || character == '_') {
			return false
		}
	}
	return true
}

func (request GrantRequest) valid(nowMS int64) bool {
	if nowMS <= 0 || request.ExpiresAt.UnixMilli() <= nowMS ||
		!validGrantID(request.ID) || !validGrantID(request.ProfileID) ||
		request.DelegationDepth < 0 || request.DelegationDepth > MaxGrantDelegationDepth {
		return false
	}
	switch request.Source {
	case OperatorGrant:
		return request.MembershipIncarnation == "" && request.ParentID == "" && request.IssuerProfileID == ""
	case MembershipGrant:
		return validGrantID(request.MembershipIncarnation) && request.ParentID == "" && request.IssuerProfileID == ""
	case DelegatedGrant:
		return request.MembershipIncarnation == "" && validGrantID(request.ParentID) && validGrantID(request.IssuerProfileID)
	default:
		return false
	}
}

const liveCommunityBinding = `m.incarnation IS NOT NULL AND m.ended_at_ms IS NULL AND NOT EXISTS (
	SELECT 1 FROM relay_community_memberships conflicting
	WHERE conflicting.community_api=m.community_api AND conflicting.community_profile_id=m.community_profile_id
	  AND conflicting.ended_at_ms IS NULL AND conflicting.relay_profile_id<>m.relay_profile_id
)`

// Reachability starts at active direct bases and follows only live, bounded
// delegation edges. A child's exact parent is required even if the parent's
// profile has another active basis.
const activeGrants = `WITH RECURSIVE active_grants (
	grant_id, profile_id, source, parent_grant_id, issued_at_ms, expires_at_ms, delegation_depth
) AS (
	SELECT g.grant_id, g.profile_id, g.source, g.parent_grant_id, g.issued_at_ms, g.expires_at_ms, g.delegation_depth
	FROM relay_admission_grants g
	LEFT JOIN relay_membership_revocations r ON r.incarnation = g.membership_incarnation
	LEFT JOIN relay_community_memberships m ON m.incarnation=g.membership_incarnation AND m.relay_profile_id=g.profile_id
	WHERE g.parent_grant_id IS NULL AND r.incarnation IS NULL
	  AND (g.membership_incarnation IS NULL OR (` + liveCommunityBinding + `))
	  AND g.revoked_at_ms IS NULL AND g.issued_at_ms <= :now_ms AND g.expires_at_ms > :now_ms
	  AND g.delegation_depth <= :max_depth
	UNION ALL
	SELECT g.grant_id, g.profile_id, g.source, g.parent_grant_id, g.issued_at_ms, g.expires_at_ms, g.delegation_depth
	FROM relay_admission_grants g
	JOIN active_grants p ON p.grant_id = g.parent_grant_id
	WHERE g.revoked_at_ms IS NULL AND g.issued_at_ms BETWEEN p.issued_at_ms AND :now_ms
	  AND g.expires_at_ms > :now_ms AND g.expires_at_ms <= p.expires_at_ms
	  AND g.issuer_profile_id = p.profile_id AND g.delegation_depth < p.delegation_depth
)`

const activeProfiles = activeGrants + `, active_profiles AS (
	SELECT profile_id, MAX(CASE WHEN source = :membership_source THEN :member ELSE :external END) AS tier
	FROM active_grants
	GROUP BY profile_id
)`

func readOccupancy(ctx context.Context, tx *sql.Tx, nowMS int64, profileID string) (Occupancy, Tier, error) {
	var count Occupancy
	var tier Tier
	err := tx.QueryRowContext(ctx, activeProfiles+`
		SELECT COUNT(*), COUNT(CASE WHEN tier = :external THEN 1 END),
		       COALESCE(MAX(CASE WHEN profile_id = :profile THEN tier END), 0)
		FROM active_profiles`,
		sql.Named("now_ms", nowMS), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("membership_source", MembershipGrant), sql.Named("member", MemberAccess),
		sql.Named("external", ExternalAccess), sql.Named("profile", profileID),
	).Scan(&count.ActiveProfiles, &count.ExternalProfiles, &tier)
	return count, tier, err
}

// OccupancyAt counts distinct admitted profiles in the caller's snapshot.
func OccupancyAt(ctx context.Context, tx *sql.Tx, now time.Time) (Occupancy, error) {
	nowMS := now.UnixMilli()
	if nowMS <= 0 {
		return Occupancy{}, ErrInvalidOccupancy
	}
	count, _, err := readOccupancy(ctx, tx, nowMS, "")
	return count, err
}

// A profile lookup or a delegation check follows only its candidate bases
// backwards. Each hop has a strictly higher, bounded delegation budget.
const grantLineageStart = `WITH RECURSIVE ancestors (
	base_grant_id, base_source, grant_id, profile_id, parent_grant_id, issuer_profile_id,
	membership_incarnation, issued_at_ms, expires_at_ms, delegation_depth
) AS (
	SELECT g.grant_id, g.source, g.grant_id, g.profile_id, g.parent_grant_id, g.issuer_profile_id,
	       g.membership_incarnation, g.issued_at_ms, g.expires_at_ms, g.delegation_depth
	FROM relay_admission_grants g
	WHERE g.revoked_at_ms IS NULL AND g.issued_at_ms <= :now_ms AND g.expires_at_ms > :now_ms
	  AND g.delegation_depth <= :max_depth AND `

const grantLineageEnd = `
	UNION ALL
	SELECT a.base_grant_id, a.base_source, p.grant_id, p.profile_id, p.parent_grant_id, p.issuer_profile_id,
	       p.membership_incarnation, p.issued_at_ms, p.expires_at_ms, p.delegation_depth
	FROM ancestors a JOIN relay_admission_grants p ON p.grant_id = a.parent_grant_id
	WHERE p.revoked_at_ms IS NULL AND p.issued_at_ms <= a.issued_at_ms AND p.expires_at_ms >= a.expires_at_ms
	  AND p.profile_id = a.issuer_profile_id AND p.delegation_depth > a.delegation_depth
	  AND p.delegation_depth <= :max_depth
), valid_bases AS (
	SELECT a.base_grant_id, a.base_source
	FROM ancestors a
	LEFT JOIN relay_membership_revocations r ON r.incarnation = a.membership_incarnation
	LEFT JOIN relay_community_memberships m ON m.incarnation=a.membership_incarnation AND m.relay_profile_id=a.profile_id
	WHERE a.parent_grant_id IS NULL AND r.incarnation IS NULL
	  AND (a.membership_incarnation IS NULL OR (` + liveCommunityBinding + `))
)`

const profileTierQuery = grantLineageStart + `g.profile_id = :profile` + grantLineageEnd + `
	SELECT COALESCE(MAX(CASE WHEN base_source = :membership_source THEN :member ELSE :external END), 0)
	FROM valid_bases`

const uniqueActiveGrantQuery = grantLineageStart + `g.profile_id = :profile` + grantLineageEnd + `
	SELECT COUNT(*), COALESCE(MIN(grant_id), ''), COALESCE(MIN(expires_at_ms), 0)
	FROM (
		SELECT g.grant_id, g.expires_at_ms
		FROM valid_bases b JOIN relay_admission_grants g ON g.grant_id = b.base_grant_id
		LIMIT 2
	)`

// UniqueActiveGrant resolves an implicit grant for legacy sessions only when
// the profile has one live lineage. An ambiguous result supplies no grant.
// Callers with an authenticated grant selection use ActiveGrantExpiry instead.
func UniqueActiveGrant(ctx context.Context, tx grantIdentityQuery, nowMS int64, profileID string) (string, int64, error) {
	if tx == nil || nowMS <= 0 || !validGrantID(profileID) {
		return "", 0, ErrInvalidGrant
	}
	var count int
	var grantID string
	var expiry int64
	err := tx.QueryRowContext(ctx, uniqueActiveGrantQuery,
		sql.Named("now_ms", nowMS), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("profile", profileID)).Scan(&count, &grantID, &expiry)
	if err != nil {
		return "", 0, err
	}
	switch count {
	case 0:
		return "", 0, ErrGrantNotFound
	case 1:
		return grantID, expiry, nil
	default:
		return "", 0, ErrGrantAmbiguous
	}
}

// TierAt reports admission provenance. Runtime policy, sessions, bans and
// operation-specific authorization remain the caller's responsibility.
func TierAt(ctx context.Context, tx *sql.Tx, now time.Time, profileID string) (Tier, error) {
	nowMS := now.UnixMilli()
	if nowMS <= 0 || !validGrantID(profileID) {
		return NoAccess, ErrInvalidOccupancy
	}
	var tier Tier
	err := tx.QueryRowContext(ctx, profileTierQuery,
		sql.Named("now_ms", nowMS), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("membership_source", MembershipGrant), sql.Named("member", MemberAccess),
		sql.Named("external", ExternalAccess), sql.Named("profile", profileID),
	).Scan(&tier)
	return tier, err
}

const parentGrantQuery = grantLineageStart + `g.grant_id = :parent` + grantLineageEnd + `
	SELECT p.profile_id, p.expires_at_ms, p.delegation_depth,
	       EXISTS(SELECT 1 FROM ancestors WHERE profile_id = :profile)
	FROM valid_bases b JOIN relay_admission_grants p ON p.grant_id = b.base_grant_id`

func checkDelegation(ctx context.Context, tx *sql.Tx, nowMS int64, request GrantRequest) error {
	var issuerProfileID string
	var expiresAtMS int64
	var remainingDepth int
	var repeatedProfile bool
	err := tx.QueryRowContext(ctx, parentGrantQuery,
		sql.Named("now_ms", nowMS), sql.Named("max_depth", MaxGrantDelegationDepth),
		sql.Named("parent", request.ParentID), sql.Named("profile", request.ProfileID),
	).Scan(&issuerProfileID, &expiresAtMS, &remainingDepth, &repeatedProfile)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrParentInactive
	}
	if err != nil {
		return err
	}
	if request.IssuerProfileID != issuerProfileID || request.ExpiresAt.UnixMilli() > expiresAtMS ||
		request.DelegationDepth >= remainingDepth {
		return ErrDelegationDenied
	}
	if repeatedProfile {
		return ErrDelegationCycle
	}
	return nil
}

// IssueGrant reserves operator or delegated admission in the caller's writer
// transaction. The caller verifies the issuer and runtime policy.
func IssueGrant(ctx context.Context, tx *sql.Tx, now time.Time, policy AdmissionPolicy, request GrantRequest) error {
	if request.Source == MembershipGrant {
		return ErrInvalidGrant
	}
	return issueGrant(ctx, tx, now, policy, request, false)
}

func issueGrant(ctx context.Context, tx *sql.Tx, now time.Time, policy AdmissionPolicy, request GrantRequest, newEnrollment bool) error {
	nowMS := now.UnixMilli()
	if !request.valid(nowMS) {
		return ErrInvalidGrant
	}
	var banned bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM main.relay_admission_profile_bans WHERE profile_id=? AND banned=1
	)`, request.ProfileID).Scan(&banned); err != nil {
		return err
	}
	if banned {
		return ErrRelayProfileBanned
	}
	switch request.Source {
	case MembershipGrant:
		var ended bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT 1 FROM relay_membership_revocations WHERE incarnation = ?)`,
			request.MembershipIncarnation,
		).Scan(&ended); err != nil {
			return err
		}
		if ended {
			return ErrMembershipEnded
		}
	case DelegatedGrant:
		if err := checkDelegation(ctx, tx, nowMS, request); err != nil {
			return err
		}
	}

	count, before, err := readOccupancy(ctx, tx, nowMS, request.ProfileID)
	if err != nil {
		return err
	}
	after := ExternalAccess
	if before == MemberAccess || request.Source == MembershipGrant {
		after = MemberAccess
	}
	if err = policy.Capacity.CheckAdmission(count, before, after); err != nil {
		return err
	}
	if err = policy.Grants.check(ctx, tx, now, request, newEnrollment); err != nil {
		return err
	}

	result, err := tx.ExecContext(ctx, `
		INSERT INTO relay_admission_grants (grant_id, profile_id, source, membership_incarnation, parent_grant_id,
			issuer_profile_id, issued_at_ms, expires_at_ms, delegation_depth)
		VALUES (?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, ?, ?)
		ON CONFLICT(grant_id) DO NOTHING`,
		request.ID, request.ProfileID, request.Source, request.MembershipIncarnation, request.ParentID,
		request.IssuerProfileID, nowMS, request.ExpiresAt.UnixMilli(), request.DelegationDepth,
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrGrantExists
	}
	return err
}

// Revoke takes effect in the caller's writer transaction. It uses no admission
// capacity check, so an independent basis can survive as over-limit external
// access. Failures must roll back the enclosing Community operation.
func Revoke(ctx context.Context, tx *sql.Tx, now time.Time, request Revocation) error {
	_, err := revoke(ctx, tx, now, request, false)
	return err
}

// RevokeGrantLineage yields only the grant IDs actually revoked by this exact
// operation, for invalidating the corresponding in-memory sessions.
func RevokeGrantLineage(ctx context.Context, tx *sql.Tx, now time.Time, grantID string) ([]string, error) {
	return revoke(ctx, tx, now, Revocation{GrantID: grantID}, true)
}

func revoke(ctx context.Context, tx *sql.Tx, now time.Time, request Revocation, collect bool) ([]string, error) {
	nowMS := now.UnixMilli()
	byMembership := request.MembershipIncarnation != ""
	if nowMS <= 0 || (request.GrantID != "" && byMembership) ||
		(byMembership && !validGrantID(request.MembershipIncarnation)) ||
		(!byMembership && !validGrantID(request.GrantID)) {
		return nil, ErrInvalidRevocation
	}

	seedQuery := "SELECT grant_id FROM relay_admission_grants WHERE grant_id = :key"
	key := request.GrantID
	if byMembership {
		key = request.MembershipIncarnation
		seedQuery = "SELECT grant_id FROM relay_admission_grants WHERE membership_incarnation = :key"
		// A tombstone also prevents later issuance if this incarnation never held a grant.
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO relay_membership_revocations (incarnation, revoked_at_ms) VALUES (?, ?)
			ON CONFLICT(incarnation) DO NOTHING`, key, nowMS); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE relay_community_memberships SET ended_at_ms=?
			WHERE incarnation=? AND ended_at_ms IS NULL`, nowMS, key); err != nil {
			return nil, err
		}
	} else {
		var found bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM relay_admission_grants WHERE grant_id = ?)", key).Scan(&found); err != nil {
			return nil, err
		}
		if !found {
			return nil, ErrGrantNotFound
		}
	}

	query := `WITH RECURSIVE revoked_grants(grant_id) AS (` + seedQuery + `
		UNION
		SELECT g.grant_id FROM relay_admission_grants g JOIN revoked_grants p ON g.parent_grant_id = p.grant_id
	)
	UPDATE relay_admission_grants SET revoked_at_ms = :now_ms
	WHERE revoked_at_ms IS NULL AND grant_id IN (SELECT grant_id FROM revoked_grants)`
	args := []any{sql.Named("key", key), sql.Named("now_ms", nowMS)}
	if !collect {
		_, err := tx.ExecContext(ctx, query, args...)
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query+` RETURNING grant_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var revoked []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		revoked = append(revoked, id)
	}
	return revoked, rows.Err()
}
