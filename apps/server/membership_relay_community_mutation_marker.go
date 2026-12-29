package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

var communityDisclosurePolicyKeys = []string{
	"Owner", "Roles", "Order", "RolePresentation", "Members",
	"RecoveryReady", "KeyRecipients", "RetiredRecipientKeys", "PolicyDevices",
	"ProfileBindings", "ImportedProfileBindings", "ProfileDeviceOrigins",
	"DetachedPolicyDevices", "InvitationUses", "MemberRemovals",
	"InheritedBanLifts", "RecoveryIdentities", "RetiredRecoverySigningKeys",
	"PolicyAnchored",
}

// The marker is durable in the same SQLite transaction as every covered
// authority mutation. A skipped direct writer cannot be laundered by a later
// guarded writer, even if that later writer restores the original row bytes.
func installCommunityDisclosureMutationTriggers(ctx context.Context, tx *sql.Tx) error {
	for _, table := range append([]string{"protected_policy"}, communityDisclosureAuthorityTables...) {
		for _, action := range []string{"INSERT", "UPDATE", "DELETE"} {
			condition := ""
			if action == "UPDATE" {
				switch table {
				case "protected_policy":
					parts := []string{"NEW.revision IS NOT OLD.revision"}
					for _, key := range communityDisclosurePolicyKeys {
						path := "$." + key
						parts = append(parts, fmt.Sprintf("json_extract(NEW.snapshot,'%s') IS NOT json_extract(OLD.snapshot,'%s')", path, path))
					}
					condition = " WHEN " + strings.Join(parts, " OR ")
				case "profiles":
					condition = " OF profile_id,identity_public_key"
				case "devices":
					condition = " OF device_id,original_profile_id,signing_public_key,identity_certificate"
				}
			}
			name := "community_disclosure_" + table + "_" + strings.ToLower(action)
			definition := fmt.Sprintf(`CREATE TRIGGER main.%s AFTER %s%s ON main.%s%s BEGIN
				UPDATE community_disclosure_mutation_marker SET serial=serial+1 WHERE id=1;
			END`, name, action, conditionForColumns(condition, action), table, conditionForWhen(condition, action))
			if _, err := tx.ExecContext(ctx, definition); err != nil {
				return err
			}
		}
	}
	return nil
}

func communityDisclosureTriggersPresent(ctx context.Context, tx *sql.Tx) bool {
	var count int
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_master
		WHERE type='trigger' AND name LIKE 'community_disclosure_%'`).Scan(&count) != nil {
		return false
	}
	return count == (len(communityDisclosureAuthorityTables)+1)*3
}

func conditionForColumns(condition, action string) string {
	if action == "UPDATE" && strings.HasPrefix(condition, " OF ") {
		return condition
	}
	return ""
}

func conditionForWhen(condition, action string) string {
	if action == "UPDATE" && strings.HasPrefix(condition, " WHEN ") {
		return condition
	}
	return ""
}
