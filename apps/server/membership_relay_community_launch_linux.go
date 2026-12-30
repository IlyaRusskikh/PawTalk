package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
)

const communityDisclosureLaunchPlanEnv = "PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN"

func configuredCommunityDisclosureLaunchPlan(binding relayHostBinding) (communityDisclosureLaunchPlan, bool, error) {
	var denied communityDisclosureLaunchPlan
	raw, present := os.LookupEnv(communityDisclosureLaunchPlanEnv)
	if !present {
		return denied, false, nil
	}
	var object map[string]json.RawMessage
	var err error
	for _, fields := range [][]string{
		{"scope", "operationId"},
		{"scope", "operationId", "issuerPublicKey"},
		{"scope", "operationId", "migrationOperationId"},
		{"scope", "operationId", "migrationOperationId", "issuerPublicKey"},
	} {
		object, err = decodeRelayDenyPolicyObject([]byte(raw), fields...)
		if err == nil {
			break
		}
	}
	if err != nil {
		return denied, true, errCommunityDisclosureHead
	}
	if _, err := decodeRelayDenyPolicyObject(object["scope"], "project", "serverId", "cutoverDigest", "relayId", "generationId"); err != nil {
		return denied, true, errCommunityDisclosureHead
	}
	var plan communityDisclosureLaunchPlan
	if json.Unmarshal([]byte(raw), &plan) != nil || !plan.Scope.valid() || !binding.valid() ||
		plan.Scope.Project != binding.Project || plan.Scope.RelayID != binding.RelayID ||
		plan.Scope.GenerationID != binding.Generation ||
		(plan.OperationID != nil && !validHexID(*plan.OperationID, 64)) ||
		(plan.MigrationOperationID != nil && !validHexID(*plan.MigrationOperationID, 64)) ||
		(plan.OperationID != nil && plan.MigrationOperationID != nil) {
		return denied, true, errCommunityDisclosureHead
	}
	if plan.IssuerPublicKey != "" {
		if _, err := decodeFixed(plan.IssuerPublicKey, 32); err != nil {
			return denied, true, errCommunityDisclosureHead
		}
	}
	return plan, true, nil
}

// Scope cannot be authorized by its self-asserted Community authority row.
// Check protected Server identity, signed cutover and the selected Relay
// generation before any first-genesis write or later Host begin.
func verifyCommunityDisclosureLaunchScope(ctx context.Context, db *sql.DB,
	scope relayCommunityAuthorityScope) error {
	if db == nil || !scope.valid() {
		return errCommunityDisclosureHead
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return errCommunityDisclosureHead
	}
	defer tx.Rollback()
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil {
		return errCommunityDisclosureHead
	}
	return nil
}
