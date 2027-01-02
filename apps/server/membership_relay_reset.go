package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"pawtalk/server/internal/relaypolicy"
)

// Order follows foreign keys. Removing the old singleton last keeps the scope
// available throughout the transaction. Broker data lives outside these tables.
const (
	relayDeviceMailboxRouteTable           = "relay_device_mailbox_route_revision"
	relayClosureControlTable               = "relay_closure_control"
	relayDirectRoutePermissionTable        = "relay_direct_route_permissions"
	relayOwnDevicePermissionTable          = "relay_own_device_permissions"
	relayOwnDeviceContentPermissionTable   = "relay_own_device_content_permissions"
	relaySignalIdentityTable               = "relay_signal_identities"
	relayDeviceMailboxTable                = "relay_device_mailbox"
	relayDeviceMailboxAckTable             = "relay_device_mailbox_ack"
	relayDeviceMailboxReleasedTable        = "relay_device_mailbox_released"
	relayDeviceMailboxSlotsTable           = "relay_device_mailbox_broker_slots"
	relayDeviceMailboxBudgetTable          = "relay_device_mailbox_broker_budget"
	relayDeviceMailboxV2SlotsTable         = "relay_device_mailbox_broker_slots_v2"
	relayDeviceMailboxV2BudgetTable        = "relay_device_mailbox_broker_budget_v2"
	relayDeviceMailboxV2FloorTable         = "relay_device_mailbox_v2_replay_floor"
	relayDeviceMailboxV2RetiredTable       = "relay_device_mailbox_v2_retired"
	relayFriendDecisionHeadsTable          = "relay_friend_decision_heads"
	relayFriendDecisionPreKeysTable        = "relay_friend_decision_successor_prekeys"
	relayFriendDecisionFencesTable         = relaypolicy.FriendDecisionEventFenceTable
	relayFriendDecisionPinsTable           = relaypolicy.FriendDecisionRosterPinsTable
	relayFriendDecisionRefsTable           = relaypolicy.FriendDecisionRosterRefsTable
	relayFriendDecisionEvidenceBudgetTable = relaypolicy.FriendDecisionEvidenceBudgetTable
	relayDeviceMailboxV2IntentTable        = "relay_device_mailbox_v2_retire_intent"
	relayDirectPairPredecessorTable        = "relay_direct_pair_predecessors"
	relayDirectPairReauthTable             = "relay_direct_pair_reauthorizations"
)

var relayOptionalMailboxTables = []string{
	relayOperatorLifetimeTable,
	relayInactivityCoverageTable,
	relayInactiveRevocationTable,
	relayIntakeModeTable,
	relayInvitationTable,
	relaypolicy.RelayOperatorTable,
	relaypolicy.GrantActivityTable,
	relaypolicy.DeviceAttachmentTable,
	relaypolicy.AttachmentUploadTable,
	relaypolicy.AttachmentTable,
	relayDeviceMailboxRouteTable,
	relayClosureControlTable,
	relayDirectConsentContactTable,
	relaySiblingConsentCollectionTable,
	relayDirectConsentRefreshTable,
	relayDirectPairReauthTable,
	relayDirectPairPredecessorTable,
	relayCandidateConsentTable,
	relayOpaqueFriendReceiptReleasedTable,
	relayOpaqueFriendEventReleasedTable,
	relayOpaqueFriendReceiptTable,
	relayOpaqueFriendEventTable,
	relaypolicy.FriendDecisionV7LeaseMarkerTable,
	relayOpaqueFriendCapabilityTable,
	relayDirectConsentOfferTable,
	relayDirectConsentTable,
	relayDirectRoutePermissionTable,
	relayOwnDevicePermissionTable,
	relayOwnDeviceContentPermissionTable,
	relayTemporaryOwnDeviceApprovalTable,
	relayPermanentOwnDevicePairTable,
	relayTemporaryEnrollmentTable,
	relaySignalIdentityTable,
	relaypolicy.ReadReceiptCapabilityTable,
	relayStandbyCapabilityTable,
	relayFileGalleryCapabilityTable,
	relayFileGalleryClockTable,
	relayFilePreviewCapabilityTable,
	relayRosterHistoryTable,
	relaypolicy.FriendResolutionTable,
	relaypolicy.FriendRequestSettlementTable,
	relaypolicy.FriendRequestSenderRosterTable,
	relaypolicy.FriendRequestAddressTable,
	relaypolicy.SignalPreKeyClaimTable,
	relaypolicy.ConsentSignalReceiptTable,
	relaypolicy.ConsentSignalPreKeyClaimTable,
	relaypolicy.OwnDeviceSignalPreKeyClaimTable,
	relaypolicy.SignalPreKeyPublicationTable,
	relayFriendDecisionLineageTable,
	relayFriendDecisionHeadsTable,
	relayFriendDecisionPreKeysTable,
	relayFriendDecisionFencesTable,
	relayFriendDecisionRefsTable, relayFriendDecisionPinsTable,
	relayFriendDecisionEvidenceBudgetTable,
	relayDeviceMailboxSlotsTable, relayDeviceMailboxBudgetTable,
	relayDeviceMailboxV2SlotsTable, relayDeviceMailboxV2BudgetTable,
	relayDeviceMailboxV2IntentTable, relayDeviceMailboxV2RetiredTable, relayDeviceMailboxV2FloorTable,
	relaypolicy.FirstContactBrokerBudgetTable,
	relayDeviceMailboxReleasedTable, relayDeviceMailboxAckTable, relayDeviceMailboxTable,
}

var relayResetTables = []string{
	relayOperatorLifetimeTable,
	relayInactivityCoverageTable,
	relayInactiveRevocationTable,
	relayIntakeModeTable,
	relayInvitationTable,
	relaypolicy.RelayOperatorTable,
	relaypolicy.GrantActivityTable,
	relaypolicy.DeviceAttachmentTable,
	relaypolicy.AttachmentUploadTable,
	relaypolicy.AttachmentTable,
	relayDeviceMailboxRouteTable,
	relayClosureControlTable,
	relayDirectConsentContactTable,
	relaySiblingConsentCollectionTable,
	relayDirectConsentRefreshTable,
	relayDirectPairReauthTable,
	relayDirectPairPredecessorTable,
	relayCandidateConsentTable,
	relayOpaqueFriendReceiptReleasedTable,
	relayOpaqueFriendEventReleasedTable,
	relayOpaqueFriendReceiptTable,
	relayOpaqueFriendEventTable,
	relaypolicy.FriendDecisionV7LeaseMarkerTable,
	relayOpaqueFriendCapabilityTable,
	relayDirectConsentOfferTable,
	relayDirectConsentTable,
	relayDirectRoutePermissionTable,
	relayOwnDevicePermissionTable,
	relayOwnDeviceContentPermissionTable,
	relayTemporaryOwnDeviceApprovalTable,
	relayPermanentOwnDevicePairTable,
	relayTemporaryEnrollmentTable,
	relaySignalIdentityTable,
	relaypolicy.ReadReceiptCapabilityTable,
	relayStandbyCapabilityTable,
	relayFileGalleryCapabilityTable,
	relayFileGalleryClockTable,
	relayFilePreviewCapabilityTable,
	relayRosterHistoryTable,
	relaypolicy.FriendResolutionTable,
	relaypolicy.FriendRequestSettlementTable,
	relaypolicy.FriendRequestSenderRosterTable,
	relaypolicy.FriendRequestAddressTable,
	relaypolicy.SignalPreKeyClaimTable,
	relaypolicy.ConsentSignalReceiptTable,
	relaypolicy.ConsentSignalPreKeyClaimTable,
	relaypolicy.OwnDeviceSignalPreKeyClaimTable,
	relaypolicy.SignalPreKeyPublicationTable,
	relayFriendDecisionLineageTable,
	relayFriendDecisionHeadsTable,
	relayFriendDecisionPreKeysTable,
	relayFriendDecisionFencesTable,
	relayFriendDecisionRefsTable, relayFriendDecisionPinsTable,
	relayFriendDecisionEvidenceBudgetTable,
	relayDeviceMailboxSlotsTable,
	relayDeviceMailboxBudgetTable,
	relayDeviceMailboxV2SlotsTable,
	relayDeviceMailboxV2BudgetTable,
	relayDeviceMailboxV2RetiredTable,
	relayDeviceMailboxV2IntentTable,
	relayDeviceMailboxV2FloorTable,
	relaypolicy.FirstContactBrokerBudgetTable,
	relayDeviceMailboxReleasedTable,
	relayDeviceMailboxAckTable,
	relayDeviceMailboxTable,
	"relay_friend_request_publications",
	"relay_friend_request_reservations",
	"relay_friend_code_uses",
	"relay_friend_codes",
	"relay_session_rosters",
	"relay_admission_grants",
	"relay_community_memberships",
	"relay_membership_revocations",
	relaypolicy.ProfileBanTable,
	"relay_server_authority",
}

var relayScopedResetTables = []string{
	relayOperatorLifetimeTable,
	relayInactivityCoverageTable,
	relayInactiveRevocationTable,
	relayIntakeModeTable,
	relayInvitationTable,
	relaypolicy.RelayOperatorTable,
	relaypolicy.GrantActivityTable,
	relaypolicy.DeviceAttachmentTable,
	relaypolicy.AttachmentUploadTable,
	relaypolicy.AttachmentTable,
	relayDeviceMailboxRouteTable,
	relayClosureControlTable,
	relayDirectConsentContactTable,
	relaySiblingConsentCollectionTable,
	relayDirectConsentRefreshTable,
	relayDirectPairReauthTable,
	relayDirectPairPredecessorTable,
	relayCandidateConsentTable,
	relayOpaqueFriendReceiptReleasedTable,
	relayOpaqueFriendEventReleasedTable,
	relayOpaqueFriendReceiptTable,
	relayOpaqueFriendEventTable,
	relaypolicy.FriendDecisionV7LeaseMarkerTable,
	relayOpaqueFriendCapabilityTable,
	relayDirectConsentOfferTable,
	relayDirectConsentTable,
	relayDirectRoutePermissionTable,
	relayOwnDevicePermissionTable,
	relayOwnDeviceContentPermissionTable,
	relayTemporaryOwnDeviceApprovalTable,
	relayPermanentOwnDevicePairTable,
	relayTemporaryEnrollmentTable,
	relaySignalIdentityTable,
	relaypolicy.ReadReceiptCapabilityTable,
	relayStandbyCapabilityTable,
	relayRosterHistoryTable,
	relaypolicy.FriendResolutionTable,
	relaypolicy.FriendRequestSettlementTable,
	relaypolicy.FriendRequestSenderRosterTable,
	relaypolicy.FriendRequestAddressTable,
	relaypolicy.SignalPreKeyClaimTable,
	relaypolicy.ConsentSignalReceiptTable,
	relaypolicy.ConsentSignalPreKeyClaimTable,
	relaypolicy.OwnDeviceSignalPreKeyClaimTable,
	relaypolicy.SignalPreKeyPublicationTable,
	relayFriendDecisionLineageTable,
	relayFriendDecisionHeadsTable,
	relayFriendDecisionPreKeysTable,
	relayFriendDecisionFencesTable,
	relayFriendDecisionRefsTable, relayFriendDecisionPinsTable,
	relayFriendDecisionEvidenceBudgetTable,
	relayDeviceMailboxSlotsTable,
	relayDeviceMailboxBudgetTable,
	relayDeviceMailboxV2SlotsTable,
	relayDeviceMailboxV2BudgetTable,
	relayDeviceMailboxV2RetiredTable,
	relayDeviceMailboxV2IntentTable,
	relayDeviceMailboxV2FloorTable,
	relaypolicy.FirstContactBrokerBudgetTable,
	relayDeviceMailboxReleasedTable,
	relayDeviceMailboxAckTable,
	relayDeviceMailboxTable,
	"relay_friend_request_publications",
	"relay_friend_request_reservations",
	"relay_friend_code_uses",
	"relay_friend_codes",
	"relay_session_rosters",
}

// resetGeneration is the SQL half of an explicitly authorized reset. The
// caller must hold the runtime fence, authenticate the exact old/new scope and
// approved head against the local authority, and isolate old broker and
// attachment generations before using this operation.
func (authority relayAuthorityDatabase) resetGeneration(ctx context.Context, previous relaypolicy.FriendCodeScope,
	approved relayHostAuthorityHead) error {
	return authority.resetGenerationWithPermit(ctx, previous, approved, nil, ctx.Err)
}

// relayResetSource describes the checkpoint table in the imported volume.
// It can select rows for removal, while the independent host permit still
// identifies the host's previous generation.
type relayResetSource struct {
	scope     relaypolicy.FriendCodeScope
	found     bool
	committed bool
}

func (authority relayAuthorityDatabase) resetGenerationWithPermit(ctx context.Context, previous relaypolicy.FriendCodeScope,
	approved relayHostAuthorityHead, source *relayResetSource, checkPermit func() error) error {
	return authority.resetGenerationWithProjection(ctx, previous, approved, source, checkPermit, nil)
}

// A policy-aware stopped worker must authenticate the Host permit and obtain
// the complete projection before entering the shared SQLite reset writer.
func (authority relayAuthorityDatabase) resetGenerationWithDenyPolicyPermit(ctx context.Context,
	plan relayDenyPolicyResetPlan, source *relayResetSource, checkPermit func() error, projection verifiedRelayDenyPolicyProjection,
) error {
	projection.rows = slices.Clone(projection.rows)
	if !projection.matchesReset(authority, plan) {
		return errRelayDenyPolicyWire
	}
	return authority.resetGenerationWithProjection(ctx, plan.Previous, plan.Head, source, checkPermit, &projection)
}

func (authority relayAuthorityDatabase) resetGenerationWithProjection(ctx context.Context, previous relaypolicy.FriendCodeScope,
	approved relayHostAuthorityHead, source *relayResetSource, checkPermit func() error, projection *verifiedRelayDenyPolicyProjection,
) error {
	if !authority.valid() || !validHexID(previous.RelayID, 64) || !validHexID(previous.GenerationID, 64) ||
		previous.GenerationID == authority.scope.GenerationID || checkPermit == nil {
		return errRelayServerAuthorityMismatch
	}
	var planned relayHostAuthorityHead
	var err error
	if projection == nil {
		planned, err = planRelayGenesis(ctx, authority.scope, approved.Operation)
	} else {
		planned, err = planRelayDenyPolicyGenesisForProtocol(ctx, authority.scope, approved.Operation,
			projection.plan.PolicyDigest, projection.rows, projection.plan.protocol())
	}
	if err != nil {
		return err
	}
	if planned != approved {
		return errRelayServerAuthorityMismatch
	}
	// The old disclosure scope cannot authorize a new Relay generation.
	// Close V38 before any reset write; Community and the Relay recovery
	// procedure remain independently available.
	invalidateCommunityDisclosure(authority.db)
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkPermit(); err != nil {
		return err
	}
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		return err
	}
	current, found, err := relayResetScope(ctx, tx)
	if err != nil {
		return err
	}
	if source != nil && *source != (relayResetSource{scope: current, found: found}) {
		return errRelayServerAuthorityMismatch
	}
	switch {
	case !found:
		// A genuinely empty Server may never have completed first genesis.
		// installGenesis below still rejects every surviving Relay row.
	case current == authority.scope:
		if projection != nil {
			if err := authority.requireDenyPolicyResetTarget(ctx, tx, approved, *projection); err != nil {
				return err
			}
			return checkPermit()
		}
		return authority.requireResetTarget(ctx, tx, approved)
	case source == nil && current != previous:
		return errRelayServerAuthorityMismatch
	default:
		if err := checkPermit(); err != nil {
			return err
		}
		if err := clearPreviousRelayState(ctx, tx, current); err != nil {
			return err
		}
	}
	if err := checkPermit(); err != nil {
		return err
	}
	if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
		return err
	}
	if projection == nil {
		err = authority.installGenesis(ctx, tx, approved)
	} else {
		err = authority.installDenyPolicyGenesis(ctx, tx, approved, *projection)
	}
	if err != nil {
		return err
	}
	if err := checkPermit(); err != nil {
		return err
	}
	return tx.Commit()
}

func clearPreviousRelayState(ctx context.Context, tx *sql.Tx, previous relaypolicy.FriendCodeScope) error {
	if err := requireRelayResetScopeRows(ctx, tx, previous); err != nil {
		return err
	}
	if _, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.ProfileBanTable); err != nil {
		return err
	}
	for _, table := range relayResetTables {
		if optionalRelayMailboxTable(table) || table == relaypolicy.ProfileBanTable {
			present, err := relayResetTableExists(ctx, tx, table)
			if err != nil {
				return err
			}
			if !present {
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM main."+table); err != nil {
			return err
		}
	}
	return nil
}

func requireRelayResetScopeRows(ctx context.Context, tx *sql.Tx, previous relaypolicy.FriendCodeScope) error {
	for _, table := range relayScopedResetTables {
		if optionalRelayMailboxTable(table) {
			present, err := relayResetTableExists(ctx, tx, table)
			if err != nil {
				return err
			}
			if !present {
				continue
			}
		}
		var foreign bool
		err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM main."+table+" WHERE relay_id IS NOT ? OR generation_id IS NOT ?)",
			previous.RelayID, previous.GenerationID).Scan(&foreign)
		if err != nil {
			return err
		}
		if foreign {
			return errRelayServerAuthorityMismatch
		}
	}
	return nil
}

func optionalRelayMailboxTable(table string) bool {
	return slices.Contains(relayOptionalMailboxTables, table)
}

func relayResetTableExists(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var present bool
	err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=? COLLATE NOCASE)", table).Scan(&present)
	return present, err
}

func requireEmptyRelayResetTables(ctx context.Context, tx *sql.Tx) error {
	for _, table := range relayResetTables {
		present, err := relayResetTableExists(ctx, tx, table)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		var rows bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM main."+table+")").Scan(&rows); err != nil {
			return err
		}
		if rows {
			return errRelayServerAuthorityMismatch
		}
	}
	return nil
}

func verifyRelayResetWriteBoundary(ctx context.Context, tx *sql.Tx) error {
	present, err := relayResetTableExists(ctx, tx, "relay_policy_schema")
	if err != nil {
		return err
	}
	if !present {
		return verifyRelayWriteBoundary(ctx, tx, relayResetTables, false)
	}
	var schema int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil {
		return err
	}
	if schema != 5 && schema != 6 {
		return verifyRelayWriteBoundary(ctx, tx, relayResetTables, false)
	}
	// These exact schema-5 triggers charge Host-approved evidence and require
	// an append-only handoff edge. Other triggers remain a reset blocker.
	trusted := map[string]struct{ table, sha256 string }{
		"relay_friend_fence_charge_insert": {relayFriendDecisionFencesTable, "b2041d5393d56ff2941f529b279d40c21f233648bdc701fcf6e0c0977fa961e3"},
		"relay_friend_fence_charge_update": {relayFriendDecisionFencesTable, "0b6df6355f6614d9ab8aa6da9c1a04d9c66ac941408dd93c9908599fb87c10fc"},
		"relay_friend_lineage_charge":      {relayFriendDecisionLineageTable, "5c644f523dd7e8ce0427fbfe38fa7392cac3b2060d283ec0d49bad45b3b90494"},
		"relay_friend_lineage_no_update":   {relayFriendDecisionLineageTable, "fc07a4a0612c56e8e0578ebcf45733dfb16a7566a90cd57d0410180456e4fe36"},
		"relay_friend_lineage_required":    {relayFriendDecisionHeadsTable, "dc660d4082a360e24b200f76cd1ac630c7db35eb680cf025468dffa67ef5242c"},
		"relay_friend_roster_pin_charge":   {relayFriendDecisionPinsTable, "9d3faec8f07b4546006b5dd88ae3c1af5b7e479d0bb2704cd7f4c2be9136f262"},
		"relay_friend_roster_ref_charge":   {relayFriendDecisionRefsTable, "7edfbd1c9e44d8f284e369b040e9f64ad6d954f1379d85d2333e59cbee34bb3e"},
	}
	rows, err := tx.QueryContext(ctx, `SELECT name,tbl_name,sql FROM main.sqlite_schema WHERE type='trigger'`)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(trusted))
	for rows.Next() {
		var name, table, statement string
		if rows.Scan(&name, &table, &statement) != nil {
			_ = rows.Close()
			return errRelayServerAuthorityMismatch
		}
		expected, ok := trusted[name]
		sum := sha256.Sum256([]byte(statement))
		if !ok || seen[name] || table != expected.table || fmt.Sprintf("%x", sum) != expected.sha256 {
			_ = rows.Close()
			return errRelayServerAuthorityMismatch
		}
		seen[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if len(seen) != len(trusted) {
		return errRelayServerAuthorityMismatch
	}
	allowed := make([]string, 0, len(trusted))
	for name := range trusted {
		allowed = append(allowed, name)
	}
	slices.Sort(allowed)
	return verifyRelayWriteBoundaryWithAllowed(ctx, tx, relayResetTables, false, allowed)
}

func verifyRelayWriteBoundary(ctx context.Context, tx *sql.Tx, tables []string, updates bool) error {
	return verifyRelayWriteBoundaryWithAllowed(ctx, tx, tables, updates, nil)
}

func verifyRelayWriteBoundaryWithAllowed(ctx context.Context, tx *sql.Tx, tables []string,
	updates bool, allowed []string) error {
	// Only callers with fixed internal identifiers specify this list.
	names := "'" + strings.Join(tables, "','") + "'"
	allowClause := ""
	if len(allowed) > 0 {
		allowClause = " AND name COLLATE NOCASE NOT IN ('" + strings.Join(allowed, "','") + "')"
	}
	var unsafe bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM main.sqlite_schema WHERE type='trigger'
			AND tbl_name COLLATE NOCASE IN ('relay_policy_schema',`+names+`)`+allowClause+`
		UNION ALL
		SELECT 1 FROM temp.sqlite_schema
			WHERE (type IN ('table','view') AND name COLLATE NOCASE IN ('relay_policy_schema',`+names+`))
			OR (type='trigger' AND tbl_name COLLATE NOCASE IN ('relay_policy_schema',`+names+`))
		UNION ALL
		SELECT 1 FROM pragma_table_list WHERE "schema"='main'
			AND name COLLATE NOCASE IN ('relay_policy_schema',`+names+`) AND (type!='table' OR strict=0)
		UNION ALL
		SELECT 1 FROM main.sqlite_schema AS source JOIN pragma_foreign_key_list(source.name, 'main') AS fk
			WHERE source.type='table' AND source.name COLLATE NOCASE NOT IN (`+names+`)
			AND fk."table" COLLATE NOCASE IN (`+names+`)
			AND CASE WHEN ? THEN fk.on_update ELSE fk.on_delete END IN ('CASCADE','SET NULL','SET DEFAULT')
	)`, updates).Scan(&unsafe)
	if err != nil {
		return err
	}
	if unsafe {
		return errRelayServerAuthorityMismatch
	}
	return nil
}

func relayResetScope(ctx context.Context, tx *sql.Tx) (relaypolicy.FriendCodeScope, bool, error) {
	var scope relaypolicy.FriendCodeScope
	var table bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.sqlite_schema
		WHERE type='table' AND name='relay_server_authority')`).Scan(&table)
	if err != nil || !table {
		return scope, false, err
	}
	err = tx.QueryRowContext(ctx, `SELECT relay_id,generation_id FROM main.relay_server_authority WHERE id=1`).
		Scan(&scope.RelayID, &scope.GenerationID)
	if errors.Is(err, sql.ErrNoRows) {
		return scope, false, nil
	}
	return scope, err == nil, err
}

func (authority relayAuthorityDatabase) requireResetTarget(ctx context.Context, tx *sql.Tx, approved relayHostAuthorityHead) error {
	head, err := authority.current(ctx, tx)
	if err != nil {
		return err
	}
	if head != approved {
		return errRelayServerAuthorityMismatch
	}
	return requirePristineRelayState(ctx, tx)
}

func (authority relayAuthorityDatabase) hasResetTarget(ctx context.Context, previous relaypolicy.FriendCodeScope,
	approved relayHostAuthorityHead) (bool, error) {
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		return false, err
	}
	current, found, err := relayResetScope(ctx, tx)
	if err != nil || !found || current == previous {
		return false, err
	}
	if current != authority.scope {
		return false, errRelayServerAuthorityMismatch
	}
	return true, authority.requireResetTarget(ctx, tx, approved)
}

// A policy-aware reset may already have committed SQLite when the one-shot
// worker dies before its seeded receipt reaches Host F. This probes only the
// exact target scope. It grants no completion: the restarted worker must
// obtain the full authenticated policy projection and prove the pristine
// target under a fresh Host permit before emitting another seeded receipt.
func (authority relayAuthorityDatabase) hasDenyPolicyResetTargetScope(ctx context.Context) (bool, error) {
	if !authority.valid() {
		return false, errRelayServerAuthorityMismatch
	}
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		return false, err
	}
	current, found, err := relayResetScope(ctx, tx)
	return err == nil && found && current == authority.scope, err
}

// inspectRestoredResetSource accepts only a valid local predecessor or the exact
// pristine target. A target in the same generation under a different Relay ID
// cannot be retargeted by rollback. The worker also checks the independent
// operation-specific payload retirement before trusting a completed target.
func (authority relayAuthorityDatabase) inspectRestoredResetSource(ctx context.Context,
	approved relayHostAuthorityHead) (relayResetSource, error) {
	return authority.inspectRestoredResetSourceWithProjection(ctx, approved, nil)
}

func (authority relayAuthorityDatabase) inspectRestoredDenyPolicyResetSource(ctx context.Context, plan relayDenyPolicyResetPlan,
	projection verifiedRelayDenyPolicyProjection,
) (relayResetSource, error) {
	if !projection.matchesReset(authority, plan) {
		return relayResetSource{}, errRelayDenyPolicyWire
	}
	return authority.inspectRestoredResetSourceWithProjection(ctx, plan.Head, &projection)
}

func (authority relayAuthorityDatabase) inspectRestoredResetSourceWithProjection(ctx context.Context,
	approved relayHostAuthorityHead, projection *verifiedRelayDenyPolicyProjection,
) (relayResetSource, error) {
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return relayResetSource{}, err
	}
	defer tx.Rollback()
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		return relayResetSource{}, err
	}
	scope, found, err := relayResetScope(ctx, tx)
	if err != nil {
		return relayResetSource{}, err
	}
	if !found {
		return relayResetSource{}, requireEmptyRelayResetTables(ctx, tx)
	}
	if scope == authority.scope {
		if projection != nil {
			return relayResetSource{scope: scope, found: true, committed: true},
				authority.requireDenyPolicyResetTarget(ctx, tx, approved, *projection)
		}
		return relayResetSource{scope: scope, found: true, committed: true}, authority.requireResetTarget(ctx, tx, approved)
	}
	if !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) ||
		scope.GenerationID == authority.scope.GenerationID {
		return relayResetSource{}, errRelayServerAuthorityMismatch
	}
	return relayResetSource{scope: scope, found: true}, requireRelayResetScopeRows(ctx, tx, scope)
}

func (authority relayAuthorityDatabase) hasRestoredResetTarget(ctx context.Context, approved relayHostAuthorityHead) (bool, error) {
	source, err := authority.inspectRestoredResetSource(ctx, approved)
	return source.committed, err
}
