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

type communityDisclosureTrigger struct {
	name, createSQL, storedSQL string
}

var communityDisclosureExpectedTriggers = communityDisclosureTriggerDefinitions()

func communityDisclosureTriggerDefinitions() []communityDisclosureTrigger {
	var definitions []communityDisclosureTrigger
	for _, table := range append([]string{"protected_policy"}, communityDisclosureAuthorityTables...) {
		for _, action := range []string{"INSERT", "UPDATE", "DELETE"} {
			columns, when := "", ""
			if action == "UPDATE" {
				switch table {
				case "protected_policy":
					parts := []string{"NEW.revision IS NOT OLD.revision"}
					for _, key := range communityDisclosurePolicyKeys {
						path := "$." + key
						parts = append(parts, fmt.Sprintf("json_extract(NEW.snapshot,'%s') IS NOT json_extract(OLD.snapshot,'%s')", path, path))
					}
					when = " WHEN " + strings.Join(parts, " OR ")
				case "profiles":
					columns = " OF profile_id,identity_public_key"
				case "devices":
					columns = " OF device_id,original_profile_id,signing_public_key,identity_certificate"
				}
			}
			name := "community_disclosure_" + table + "_" + strings.ToLower(action)
			createSQL := fmt.Sprintf(`CREATE TRIGGER main.%s AFTER %s%s ON main.%s%s BEGIN
				UPDATE community_disclosure_mutation_marker SET serial=serial+1 WHERE id=1;
			END`, name, action, columns, table, when)
			definitions = append(definitions, communityDisclosureTrigger{name: name, createSQL: createSQL,
				storedSQL: strings.Replace(createSQL, "CREATE TRIGGER main.", "CREATE TRIGGER ", 1)})
		}
	}
	return definitions
}

// The marker is durable in the same SQLite transaction as every covered
// authority mutation. A skipped direct writer cannot be laundered by a later
// guarded writer, even if that later writer restores the original row bytes.
func installCommunityDisclosureMutationTriggers(ctx context.Context, tx *sql.Tx) error {
	for _, trigger := range communityDisclosureExpectedTriggers {
		if _, err := tx.ExecContext(ctx, trigger.createSQL); err != nil {
			return err
		}
	}
	return nil
}

func communityDisclosureTriggersPresent(ctx context.Context, tx *sql.Tx) bool {
	return communityDisclosureTriggersPresentFor(ctx, tx, communityDisclosureExpectedTriggers)
}

func communityDisclosureTriggersPresentBeforeConsent(ctx context.Context, tx *sql.Tx) bool {
	// The consent table is the final table in the canonical projection and has
	// exactly three INSERT/UPDATE/DELETE marker triggers.
	return communityDisclosureTriggersPresentFor(ctx, tx,
		communityDisclosureExpectedTriggers[:len(communityDisclosureExpectedTriggers)-3])
}

func communityDisclosureTriggersPresentFor(ctx context.Context, tx *sql.Tx, definitions []communityDisclosureTrigger) bool {
	rows, err := tx.QueryContext(ctx, `SELECT name,sql FROM main.sqlite_master
		WHERE type='trigger' AND name GLOB 'community_disclosure_*'`)
	if err != nil {
		return false
	}
	defer rows.Close()
	expected := make(map[string]string, len(definitions))
	for _, trigger := range definitions {
		expected[trigger.name] = trigger.storedSQL
	}
	seen := 0
	for rows.Next() {
		var name, definition string
		if rows.Scan(&name, &definition) != nil || expected[name] != definition {
			return false
		}
		seen++
	}
	return rows.Err() == nil && seen == len(expected)
}
