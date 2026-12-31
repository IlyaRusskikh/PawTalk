package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"

	"pawtalk/server/internal/relaypolicy"
)

func relayDenyPolicyRowsDigest(rows []relayDenyPolicyRow, limit int) (string, error) {
	if rows == nil || len(rows) > limit {
		return "", errRelayDenyPolicyWire
	}
	digest := sha256.New()
	digest.Write([]byte("["))
	var previous string
	for i, row := range rows {
		if !validHexID(row.ProfileID, 64) || row.ProfileID <= previous ||
			row.Revision <= 0 || row.Revision > relayHostSafeInteger ||
			row.ChangedAtMS <= 0 || row.ChangedAtMS > relayHostSafeInteger {
			return "", errRelayDenyPolicyWire
		}
		encoded, err := json.Marshal([4]any{row.ProfileID, row.Banned, row.Revision, row.ChangedAtMS})
		if err != nil {
			return "", err
		}
		if i != 0 {
			digest.Write([]byte(","))
		}
		digest.Write(encoded)
		previous = row.ProfileID
	}
	digest.Write([]byte("]"))
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// Read the complete moderation projection from the same SQL snapshot as the
// authority head. An absent additive table is the verified empty v2 policy.
func readRelayDenyPolicyRows(ctx context.Context, tx *sql.Tx, limit int) ([]relayDenyPolicyRow, string, error) {
	if tx == nil || limit < 1 || limit > relayStartupMaxAuthorityRows {
		return nil, "", errRelayDenyPolicyWire
	}
	present, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.ProfileBanTable)
	if err != nil {
		return nil, "", err
	}
	projection := make([]relayDenyPolicyRow, 0)
	if present {
		rows, err := tx.QueryContext(ctx, `SELECT profile_id,banned,revision,changed_at_ms
			FROM main.relay_admission_profile_bans ORDER BY profile_id`)
		if err != nil {
			return nil, "", err
		}
		for rows.Next() {
			var row relayDenyPolicyRow
			if err := rows.Scan(&row.ProfileID, &row.Banned, &row.Revision, &row.ChangedAtMS); err != nil {
				rows.Close()
				return nil, "", err
			}
			projection = append(projection, row)
			if len(projection) > limit {
				rows.Close()
				return nil, "", errRelayDenyPolicyWire
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, "", err
		}
	}
	digest, err := relayDenyPolicyRowsDigest(projection, limit)
	return projection, digest, err
}

// Planning operates only in memory. Matching a plan's digest never establishes
// the authority to seed a stopped Server volume.
func planRelayDenyPolicyGenesis(ctx context.Context, scope relaypolicy.FriendCodeScope, operation, policyDigest string,
	rows []relayDenyPolicyRow,
) (relayHostAuthorityHead, error) {
	return planRelayDenyPolicyGenesisForProtocol(ctx, scope, operation, policyDigest, rows, 3)
}

func planRelayDenyPolicyGenesisForProtocol(ctx context.Context, scope relaypolicy.FriendCodeScope, operation, policyDigest string,
	rows []relayDenyPolicyRow, protocol int,
) (relayHostAuthorityHead, error) {
	digest, err := relayDenyPolicyRowsDigest(rows, relayStartupMaxAuthorityRows)
	if err != nil || digest != policyDigest {
		return relayHostAuthorityHead{}, errRelayDenyPolicyWire
	}
	return planRelayGenesisWithSeedProtocol(ctx, scope, operation, func(ctx context.Context, tx *sql.Tx) error {
		return seedRelayDenyPolicyRows(ctx, tx, rows)
	}, protocol)
}

func seedRelayDenyPolicyRows(ctx context.Context, tx *sql.Tx, rows []relayDenyPolicyRow) error {
	if err := relaypolicy.EnsureProfileBanSchema(ctx, tx); err != nil {
		return err
	}
	insert, err := tx.PrepareContext(ctx, `INSERT INTO main.relay_admission_profile_bans
		(profile_id,banned,revision,changed_at_ms) VALUES (?,?,?,?)`)
	if err != nil {
		return err
	}
	defer insert.Close()
	for _, row := range rows {
		if _, err := insert.ExecContext(ctx, row.ProfileID, row.Banned, row.Revision, row.ChangedAtMS); err != nil {
			return err
		}
	}
	return nil
}

func (projection verifiedRelayDenyPolicyProjection) matchesReset(authority relayAuthorityDatabase,
	plan relayDenyPolicyResetPlan,
) bool {
	if !authority.valid() || !plan.valid() || projection.plan.normalized() != plan.normalized() ||
		plan.protocol() != relayDenyPolicyAuthorityProtocol(authority) ||
		plan.Binding.RelayID != authority.scope.RelayID || plan.Binding.Generation != authority.scope.GenerationID {
		return false
	}
	digest, err := relayDenyPolicyRowsDigest(projection.rows, authority.maxRows)
	return err == nil && digest == plan.PolicyDigest
}

func relayDenyPolicyAuthorityProtocol(authority relayAuthorityDatabase) int {
	if authority.protocol == 0 {
		return 3
	}
	return authority.protocol
}

func (authority relayAuthorityDatabase) installDenyPolicyGenesis(ctx context.Context, tx *sql.Tx, approved relayHostAuthorityHead,
	projection verifiedRelayDenyPolicyProjection,
) error {
	if err := requireEmptyRelayResetTables(ctx, tx); err != nil {
		return err
	}
	if projection.plan.protocol() != relayDenyPolicyAuthorityProtocol(authority) {
		return errRelayServerAuthorityMismatch
	}
	if authority.protocol >= 4 {
		if err := ensureRelayPreacceptGenesisSchema(ctx, tx); err != nil {
			return err
		}
	}
	if authority.protocol >= 5 {
		if err := ensureRelayDecisionHeadGenesisSchema(ctx, tx); err != nil {
			return err
		}
	}
	if authority.protocol == 6 {
		if err := ensureRelaySuccessorPreKeyGenesisSchema(ctx, tx); err != nil {
			return err
		}
	}
	if err := seedRelayDenyPolicyRows(ctx, tx, projection.rows); err != nil {
		return err
	}
	digest, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		return err
	}
	if digest != approved.Digest {
		return errRelayServerAuthorityMismatch
	}
	return authority.insertGenesisHead(ctx, tx, approved)
}

func (authority relayAuthorityDatabase) requireDenyPolicyResetTarget(ctx context.Context, tx *sql.Tx, approved relayHostAuthorityHead,
	projection verifiedRelayDenyPolicyProjection,
) error {
	head, err := authority.current(ctx, tx)
	if err != nil {
		return err
	}
	if head != approved {
		return errRelayServerAuthorityMismatch
	}
	if err := requirePristineRelayStateWithPolicy(ctx, tx, true); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT profile_id,banned,revision,changed_at_ms
		FROM main.relay_admission_profile_bans ORDER BY profile_id LIMIT ?`, len(projection.rows)+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	var stored []relayDenyPolicyRow
	for rows.Next() {
		var row relayDenyPolicyRow
		if err := rows.Scan(&row.ProfileID, &row.Banned, &row.Revision, &row.ChangedAtMS); err != nil {
			return err
		}
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !slices.Equal(stored, projection.rows) {
		return errRelayServerAuthorityMismatch
	}
	return nil
}
