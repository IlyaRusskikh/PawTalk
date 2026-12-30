package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"sort"
	"strconv"

	"pawtalk/server/internal/access"
)

var errCommunityDisclosureProjection = errors.New("Community disclosure authority projection unavailable")

// Only authority-bearing tables belong here. Message, media, receipt and
// presence rows must not force a Host transition for every delivery.
var communityDisclosureAuthorityTables = []string{
	"protected_policy_proofs", "protected_invites", "protected_invite_admissions",
	"protected_invite_device_keys", "profiles", "devices", "memberships",
	"profile_bindings", "profile_controls", "ban_actions", "ban_subjects",
	"relay_admission_grants", "relay_community_memberships", "relay_membership_revocations",
	"relay_session_rosters", "relay_admission_profile_bans", "relay_direct_route_permissions",
	"community_disclosure_consents",
}

// Profile presentation edits and device labels do not change who may disclose
// a common Community. Keep their immutable identity columns in the projection;
// the remaining tables are conservatively covered in full until every writer
// and field has been classified.
var communityDisclosureAuthorityColumns = map[string]string{
	"profiles": "profile_id,identity_public_key",
	"devices":  "device_id,original_profile_id,signing_public_key,identity_certificate",
}

func projectionPart(h hash.Hash, value []byte) error {
	if len(value) > 1<<20 {
		return errCommunityDisclosureProjection
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(value)
	return nil
}

func projectionValue(h hash.Hash, value any) error {
	switch v := value.(type) {
	case nil:
		return projectionPart(h, []byte("null"))
	case int64:
		return projectionPart(h, []byte("i"+strconv.FormatInt(v, 10)))
	case float64:
		return projectionPart(h, []byte("f"+strconv.FormatFloat(v, 'g', -1, 64)))
	case string:
		if err := projectionPart(h, []byte("s")); err != nil {
			return err
		}
		return projectionPart(h, []byte(v))
	case []byte:
		if err := projectionPart(h, []byte("b")); err != nil {
			return err
		}
		return projectionPart(h, v)
	default:
		return errCommunityDisclosureProjection
	}
}

func projectCommunityDisclosureTable(ctx context.Context, tx *sql.Tx, output hash.Hash, table string) error {
	columnsSQL := "*"
	if explicit, ok := communityDisclosureAuthorityColumns[table]; ok {
		columnsSQL = explicit
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+columnsSQL+" FROM main."+table)
	if err != nil {
		return errors.Join(errCommunityDisclosureProjection, err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || len(columns) == 0 || len(columns) > 64 {
		return errors.Join(errCommunityDisclosureProjection, err)
	}
	if err := projectionPart(output, []byte(table)); err != nil {
		return err
	}
	for _, column := range columns {
		if err := projectionPart(output, []byte(column)); err != nil {
			return err
		}
	}
	var hashes [][32]byte
	for rows.Next() {
		if len(hashes) >= 100_000 {
			return errCommunityDisclosureProjection
		}
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return errors.Join(errCommunityDisclosureProjection, err)
		}
		h := sha256.New()
		for _, value := range values {
			if err := projectionValue(h, value); err != nil {
				return err
			}
		}
		var digest [32]byte
		copy(digest[:], h.Sum(nil))
		hashes = append(hashes, digest)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(errCommunityDisclosureProjection, err)
	}
	sort.Slice(hashes, func(i, j int) bool { return bytes.Compare(hashes[i][:], hashes[j][:]) < 0 })
	for _, digest := range hashes {
		_, _ = output.Write(digest[:])
	}
	return nil
}

// communityDisclosureAuthorityDigest is computed inside one SQLite snapshot.
// The separate Host head commits to these bytes; a Server-local digest never
// proves freshness by itself.
func communityDisclosureAuthorityDigest(ctx context.Context, tx *sql.Tx) (string, error) {
	return communityDisclosureAuthorityDigestWithTables(ctx, tx, communityDisclosureAuthorityTables)
}

// Only the one-use Host-authorized migration may read this historical shape.
// The old Host head predates community_disclosure_consents; after migration all
// ordinary readers require the complete current projection.
func communityDisclosureAuthorityDigestBeforeConsent(ctx context.Context, tx *sql.Tx) (string, error) {
	return communityDisclosureAuthorityDigestWithTables(ctx, tx,
		communityDisclosureAuthorityTables[:len(communityDisclosureAuthorityTables)-1])
}

func communityDisclosureAuthorityDigestWithTables(ctx context.Context, tx *sql.Tx, tables []string) (string, error) {
	if tx == nil {
		return "", errCommunityDisclosureProjection
	}
	h := sha256.New()
	if err := projectionPart(h, []byte("pawtalk-community-disclosure-authority-v1")); err != nil {
		return "", err
	}
	var snapshot []byte
	if err := tx.QueryRowContext(ctx, `SELECT snapshot FROM main.protected_policy WHERE id=1`).Scan(&snapshot); err != nil {
		return "", errors.Join(errCommunityDisclosureProjection, err)
	}
	var state access.State
	if json.Unmarshal(snapshot, &state) != nil {
		return "", errCommunityDisclosureProjection
	}
	// Changes to message positions, epoch windows, archives and poll results do
	// not affect common Community membership. Keep the admitted identities,
	// signed policy actors and removal state instead of the whole snapshot.
	authority := map[string]any{
		"rolesAndMembers":            state.RoleSnapshot,
		"recoveryReady":              state.RecoveryReady,
		"keyRecipients":              state.KeyRecipients,
		"retiredRecipientKeys":       state.RetiredRecipientKeys,
		"policyDevices":              state.PolicyDevices,
		"profileBindings":            state.ProfileBindings,
		"importedProfileBindings":    state.ImportedProfileBindings,
		"profileDeviceOrigins":       state.ProfileDeviceOrigins,
		"detachedPolicyDevices":      state.DetachedPolicyDevices,
		"invitationUses":             state.InvitationUses,
		"memberRemovals":             state.MemberRemovals,
		"inheritedBanLifts":          state.InheritedBanLifts,
		"recoveryIdentities":         state.RecoveryIdentities,
		"retiredRecoverySigningKeys": state.RetiredRecoverySigningKeys,
		"policyAnchored":             state.PolicyAnchored,
	}
	canonical, err := json.Marshal(authority)
	if err != nil {
		return "", errors.Join(errCommunityDisclosureProjection, err)
	}
	if err := projectionPart(h, canonical); err != nil {
		return "", err
	}
	for _, table := range tables {
		if err := projectCommunityDisclosureTable(ctx, tx, h, table); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
