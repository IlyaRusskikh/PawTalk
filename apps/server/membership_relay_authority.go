package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayServerAuthorityMismatch = errors.New("relay Server authority checkpoint does not match")

type relayAuthorityDatabase struct {
	db       *sql.DB
	scope    relaypolicy.FriendCodeScope
	maxRows  int
	protocol int                                           // zero preserves the qualified v3 projection
	f7Plan   *relaypolicy.DeviceMailboxBudgetSplitApproval // read-only stopped projection only
}

func relayPlannedBudgetProjection(label string, budget relaypolicy.DeviceMailboxBrokerBudget, digest string) relayAuthorityRows {
	query := fmt.Sprintf(`SELECT json_array(CAST(x'%x' AS TEXT),%d,%d,%d,%d)`,
		[]byte(budget.StreamID), budget.MaxRecords, budget.MaxBytes,
		budget.PayloadOverheadBytes, budget.MarkerBytes)
	if digest != "" {
		query = fmt.Sprintf(`SELECT json_array(CAST(x'%x' AS TEXT),%d,%d,%d,%d,CAST(x'%x' AS TEXT))`,
			[]byte(budget.StreamID), budget.MaxRecords, budget.MaxBytes,
			budget.PayloadOverheadBytes, budget.MarkerBytes, []byte(digest))
	}
	return relayAuthorityRows{label: label, query: query, scoped: false}
}

func (authority relayAuthorityDatabase) valid() bool {
	return authority.db != nil && validHexID(authority.scope.RelayID, 64) &&
		validHexID(authority.scope.GenerationID, 64) && authority.maxRows > 0 && int64(authority.maxRows) <= relayHostSafeInteger &&
		(authority.protocol == 0 || authority.protocol == 3 || authority.protocol == 4 || authority.protocol == 5 || authority.protocol == 6 || authority.protocol == 7 || authority.protocol == 8)
}

type relayAuthorityRows struct {
	label  string
	query  string
	scoped bool
}

// Preserve this projection as part of the checkpoint format. Code consumption
// is authority state: restoring an old use could resurrect a spent code.
// Broker payload, publication and queue cleanup remain separate journals.
var relayAuthorityProjection = []relayAuthorityRows{
	{"schema", `SELECT json_array(id,version) FROM main.relay_policy_schema ORDER BY id`, false},
	{"grants", `SELECT json_array(grant_id,profile_id,source,membership_incarnation,parent_grant_id,issuer_profile_id,
		issued_at_ms,expires_at_ms,delegation_depth,revoked_at_ms)
		FROM relay_admission_grants ORDER BY grant_id`, false},
	{"memberships", `SELECT json_array(incarnation,community_api,community_profile_id,relay_profile_id,ended_at_ms)
		FROM relay_community_memberships ORDER BY incarnation`, false},
	{"membership-revocations", `SELECT json_array(incarnation,revoked_at_ms)
		FROM relay_membership_revocations ORDER BY incarnation`, false},
	{"friend-codes", `SELECT json_array(code_id,hex(code_digest),recipient_id,issuer_grant_id,issued_at_ms,expires_at_ms,use_limit,revoked_at_ms)
		FROM relay_friend_codes WHERE relay_id=? AND generation_id=? ORDER BY code_id`, true},
	{"friend-code-uses", `SELECT json_array(requester_id,request_id,code_id,hex(ciphertext_digest),expires_at_ms)
		FROM relay_friend_code_uses WHERE relay_id=? AND generation_id=? ORDER BY requester_id,request_id`, true},
	{"device-rosters", `SELECT json_array(profile_id,proof,before_authority,quarantined)
		FROM relay_session_rosters WHERE relay_id=? AND generation_id=? ORDER BY profile_id`, true},
}

// An empty additive ledger preserves the pre-feature digest. Keep these
// projections in checkpoint order, including the retained revocations.
var relayOptionalAuthorityProjection = []struct {
	table string
	rows  relayAuthorityRows
}{
	{relayDirectRoutePermissionTable, relayAuthorityRows{"direct-routes", `
		SELECT json_array(sender_id,sender_device_id,recipient_id,recipient_device_id,
			sender_grant_id,recipient_grant_id,revision,expires_at_ms,revoked)
		FROM main.relay_direct_route_permissions WHERE relay_id=? AND generation_id=?
		ORDER BY sender_id,sender_device_id,recipient_id,recipient_device_id`, true}},
	{relayOwnDevicePermissionTable, relayAuthorityRows{"own-device-permissions", `
		SELECT json_array(profile_id,sender_device_id,recipient_device_id,
			roster_head,grant_id,revision,expires_at_ms,revoked)
		FROM main.relay_own_device_permissions WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,sender_device_id,recipient_device_id`, true}},
	{relayOwnDeviceContentPermissionTable, relayAuthorityRows{"own-device-content-permissions", `
		SELECT json_array(profile_id,sender_device_id,recipient_device_id,
			roster_head,grant_id,revision,expires_at_ms,revoked,approval_digest,issue_operation,revoke_operation)
		FROM main.relay_own_device_content_permissions WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,sender_device_id,recipient_device_id`, true}},
	{relayTemporaryEnrollmentTable, relayAuthorityRows{"temporary-device-enrollment", `
		SELECT json_array(profile_id,device_id,server_id,cutover_digest,anchor_digest,community_profile_id,community_device_id,
			grant_id,roster_head,revision,recorded_at_ms,expires_at_ms)
		FROM main.relay_temporary_device_enrollment WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,device_id`, true}},
	{relayTemporaryOwnDeviceApprovalTable, relayAuthorityRows{"temporary-own-device-approvals", `
		SELECT json_array(profile_id,first_device,second_device,digest,first_witness,second_witness,first_revision,second_revision,revoked)
		FROM main.relay_temporary_own_device_approvals WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,first_device,second_device`, true}},
	{relayPermanentOwnDevicePairTable, relayAuthorityRows{"permanent-own-device-pairs", `
		SELECT json_array(profile_id,first_device,second_device,approval_digest,issue_operation,revoke_operation,
			first_revision,second_revision,roster_head,grant_id,expires_at_ms)
		FROM main.relay_permanent_own_device_pairs WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,first_device,second_device`, true}},
	{relayDirectConsentTable, relayAuthorityRows{"direct-route-consent", `
		SELECT json_array(first_profile,first_device,second_profile,second_device,
			fence,terms_digest,challenge,challenge_expires_at_ms,confirmations,revocation_digest)
		FROM main.relay_direct_route_consent WHERE relay_id=? AND generation_id=?
		ORDER BY first_profile,first_device,second_profile,second_device`, true}},
	{relaypolicy.SignalPreKeyPublicationTable, relayAuthorityRows{"ordinary-signal-prekeys", `
		SELECT json_array(profile_id,device_id,roster_head,grant_id,ec_prekey_id,pq_prekey_id,expires_at_ms,proof)
		FROM main.relay_signal_prekey_publications WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,device_id,ec_prekey_id`, true}},
	{relaypolicy.SignalPreKeyClaimTable, relayAuthorityRows{"claimed-signal-prekeys", `
		SELECT json_array(code_id,requester_id,requester_device_id,requester_grant_id,request_id,
			recipient_id,recipient_device_id,ec_prekey_id)
		FROM main.relay_signal_prekey_claims WHERE relay_id=? AND generation_id=?
		ORDER BY code_id,recipient_device_id`, true}},
	{relaypolicy.ConsentSignalPreKeyClaimTable, relayAuthorityRows{"consent-claimed-signal-prekeys", `
		SELECT json_array(consent_digest,attempt_id,requester_id,requester_device_id,requester_grant_id,
			requester_roster_head,recipient_id,recipient_device_id,ec_prekey_id)
		FROM main.relay_consent_signal_prekey_claims WHERE relay_id=? AND generation_id=?
		ORDER BY consent_digest`, true}},
	{relaypolicy.OwnDeviceSignalPreKeyClaimTable, relayAuthorityRows{"own-device-claimed-signal-prekeys", `
		SELECT json_array(consent_digest,attempt_id,requester_id,requester_device_id,requester_grant_id,
			requester_roster_head,recipient_id,recipient_device_id,ec_prekey_id)
		FROM main.relay_own_device_signal_prekey_claims WHERE relay_id=? AND generation_id=?
		ORDER BY consent_digest`, true}},
	{relaypolicy.ConsentSignalReceiptTable, relayAuthorityRows{"consent-signal-receipts", `
		SELECT json_array(consent_digest,expires_at_ms,hex(ciphertext))
		FROM main.relay_consent_signal_receipts WHERE relay_id=? AND generation_id=?
		ORDER BY consent_digest`, true}},
	{relaypolicy.FriendRequestAddressTable, relayAuthorityRows{"addressed-friend-requests", `
		SELECT json_array(requester_id,request_id,recipient_id,recipient_device_id,requester_device_id,
			requester_grant_id,sender_signal_proof)
		FROM main.relay_friend_request_addresses WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id`, true}},
	{relaypolicy.FriendResolutionTable, relayAuthorityRows{"friend-resolutions", `
		SELECT json_array(requester_id,request_id,ciphertext_bytes,hex(ciphertext_digest),expires_at_ms)
		FROM main.relay_friend_resolutions WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id`, true}},
	{relaypolicy.FriendRequestSenderRosterTable, relayAuthorityRows{"friend-request-sender-rosters", `
		SELECT json_array(requester_id,request_id,sender_roster,verified_at_ms)
		FROM main.relay_friend_request_sender_rosters WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id`, true}},
	{relayRosterHistoryTable, relayAuthorityRows{"device-roster-history", `
		SELECT json_array(profile_id,revision,proof)
		FROM main.relay_session_roster_history WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,revision`, true}},
	{relayDirectConsentOfferTable, relayAuthorityRows{"direct-consent-offers", `
		SELECT json_array(requester_id,request_id,terms_digest,
			first_profile,first_device,first_grant,first_roster,second_profile,second_device,second_grant,second_roster,
			first_revision,second_revision,expires_at_ms,policy_expires_at_ms,challenge,challenge_expires_at_ms,fence)
		FROM main.relay_direct_consent_offers WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id`, true}},
	{relayCandidateConsentTable, relayAuthorityRows{"direct-candidate-consents", `
		SELECT json_array(rendezvous_digest,first_profile,first_device,first_grant,first_roster,
			peer_profile,peer_device,expires_at_ms,terms_digest)
		FROM main.relay_candidate_consents WHERE relay_id=? AND generation_id=?
		ORDER BY rendezvous_digest`, true}},
	{relayDirectConsentRefreshTable, relayAuthorityRows{"direct-consent-refreshes", `
		SELECT json_array(anchor_digest,terms_digest,confirmations)
		FROM main.relay_direct_consent_refreshes WHERE relay_id=? AND generation_id=?
		ORDER BY anchor_digest`, true}},
	// These tables are installed together only after the Host protocol floor is
	// raised. Include every retained predecessor and terminal operation in the
	// authority head before the reauthorization API can be activated.
	{relayDirectPairPredecessorTable, relayAuthorityRows{"direct-pair-predecessors", `
		SELECT json_array(first_profile,first_device,second_profile,second_device,
			consent_digest,consent_fence,offer_digest,first_revision,second_revision,
			first_grant,second_grant,first_roster,second_roster,expires_at_ms)
		FROM main.relay_direct_pair_predecessors WHERE relay_id=? AND generation_id=?
		ORDER BY first_profile,first_device,second_profile,second_device,consent_digest`, true}},
	{relayDirectPairReauthTable, relayAuthorityRows{"direct-pair-reauthorizations", `
		SELECT json_array(operation_id,first_profile,first_device,second_profile,second_device,
			predecessor_digest,predecessor_fence,first_revision,second_revision,
			first_grant,second_grant,first_roster,second_roster,scope,policy_digest,challenge,
			terms_digest,challenge_expires_at_ms,lease_expires_at_ms,confirmations,status,committed_digest)
		FROM main.relay_direct_pair_reauthorizations WHERE relay_id=? AND generation_id=?
		ORDER BY operation_id`, true}},
	{relayDirectConsentContactTable, relayAuthorityRows{"direct-consent-contact-fences", `
		SELECT json_array(requester_id,request_id,first_profile,first_device,second_profile,second_device,fence)
		FROM main.relay_direct_consent_contacts WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id`, true}},
	{relaySiblingConsentCollectionTable, relayAuthorityRows{"sibling-consent-collections", `
		SELECT json_array(attempt_id,target_profile,target_device,expires_at_ms,body)
		FROM main.relay_sibling_consent_collections WHERE relay_id=? AND generation_id=?
		ORDER BY attempt_id`, true}},
	// Pin the durable budget so rollback cannot re-enable first provisioning.
	{relayDeviceMailboxBudgetTable, relayAuthorityRows{"device-mailbox-broker-budget", `
		SELECT json_array(stream_id,max_records,max_bytes,payload_overhead_bytes,marker_bytes)
		FROM main.relay_device_mailbox_broker_budget WHERE relay_id=? AND generation_id=?`, true}},
	{relaypolicy.FirstContactBrokerBudgetTable, relayAuthorityRows{"first-contact-broker-budget", `
		SELECT json_array(max_envelope_bytes,max_reserved_bytes,max_reservations,max_retained_reservations,resolutions)
		FROM main.relay_first_contact_broker_budget WHERE relay_id=? AND generation_id=?`, true}},
	{relaypolicy.ProfileBanTable, relayAuthorityRows{"relay-profile-bans", `
		SELECT json_array(profile_id,banned,revision,changed_at_ms)
		FROM main.relay_admission_profile_bans ORDER BY profile_id`, false}},
	{relaypolicy.GrantActivityTable, relayAuthorityRows{"relay-grant-activity", `
		SELECT json_array(grant_id,connected_ms,sent_ms,received_ms)
		FROM main.relay_grant_activity WHERE relay_id=? AND generation_id=? ORDER BY grant_id`, true}},
	{relayInactivityCoverageTable, relayAuthorityRows{"relay-inactivity-coverage", `
		SELECT json_array(runtime_id,since_ms,at_ms,clean)
		FROM main.relay_inactivity_coverage WHERE relay_id=? AND generation_id=?`, true}},
	{relayInactiveRevocationTable, relayAuthorityRows{"relay-inactivity-revocations", `
		SELECT json_array(grant_id,retired_ms)
		FROM main.relay_inactivity_revocations WHERE relay_id=? AND generation_id=? ORDER BY grant_id`, true}},
	{relayIntakeModeTable, relayAuthorityRows{"relay-intake-mode", `
		SELECT json_array(mode,operation) FROM main.relay_intake_mode WHERE relay_id=? AND generation_id=?`, true}},
	{relaypolicy.RelayOperatorTable, relayAuthorityRows{"relay-operator-scopes", `
		SELECT json_array(cutover_digest,original_profile_id,effective_profile_id,device_id,revision,scopes,retired)
		FROM main.relay_operator_scopes WHERE relay_id=? AND generation_id=?
		ORDER BY cutover_digest,original_profile_id,effective_profile_id,device_id`, true}},
	{relayInvitationTable, relayAuthorityRows{"relay-admission-invitations", `
		SELECT json_array(invite_id,token_digest,profile_id,expires_ms,grant_expires_ms,issuer_cutover,issuer_original,
			issuer_effective,issuer_device,issuer_revision,state,redeemed_device)
		FROM main.relay_admission_invitations WHERE relay_id=? AND generation_id=? ORDER BY invite_id`, true}},
	{relayOperatorLifetimeTable, relayAuthorityRows{"relay-grant-lifetime-policy", `
		SELECT json_array(max_lifetime_ms) FROM main.relay_grant_lifetime_policy WHERE relay_id=? AND generation_id=?`, true}},
}

// These tables require a new Host authority projection. A v3 runtime must
// reject their presence even when empty: otherwise an older Server could
// reopen a restored volume and authorize from a digest that omitted them.
const relayOpaqueFriendCapabilityTable = "relay_friend_opaque_capabilities"
const relayOpaqueFriendEventTable = "relay_friend_opaque_events"
const relayOpaqueFriendReceiptTable = "relay_friend_opaque_receipts"
const relayOpaqueFriendEventReleasedTable = "relay_friend_opaque_event_released"
const relayOpaqueFriendReceiptReleasedTable = "relay_friend_opaque_receipt_released"

// Host authority commits only admission-changing capability state. Events,
// broker sequences and transport ACKs are payload/queue state, reconciled by
// their own checkpoint and never used to mint authority from a restored DB.
var relayOpaqueFriendAuthorityProjection = []relayAuthorityRows{
	{"preaccept-capabilities", `SELECT json_array(hex(secret_digest),request_id,sender_id,sender_device_id,sender_grant_id,
		recipient_id,recipient_device_id,recipient_grant_id,issued_at_ms,expires_at_ms,revoked_at_ms)
		FROM main.relay_friend_opaque_capabilities WHERE relay_id=? AND generation_id=?
		ORDER BY secret_digest`, true},
}

var relayFriendDecisionV7LeaseMarkerProjection = relayAuthorityRows{
	"preaccept-f7-holder-lease-markers", `SELECT json_array(hex(secret_digest),lease_json,genesis_json)
		FROM main.relay_friend_decision_v7_lease_markers WHERE relay_id=? AND generation_id=?
		ORDER BY secret_digest`, true,
}

const relayFriendDecisionHeadTable = "relay_friend_decision_heads"

var relayFriendDecisionHeadAuthorityProjection = relayAuthorityRows{
	"preaccept-decision-heads", `SELECT json_array(requester_id,request_id,request_digest,recipient_id,
		current_device_id,epoch,head_digest,phase,pending_digest,ack_digest,closed_at_ms,commitment_json)
		FROM main.relay_friend_decision_heads WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id`, true,
}

const relayFriendDecisionSuccessorPreKeyTable = relaypolicy.FriendDecisionSuccessorPreKeyTable

const relayFriendDecisionEventFenceTable = relaypolicy.FriendDecisionEventFenceTable
const relayFriendDecisionRosterPinsTable = relaypolicy.FriendDecisionRosterPinsTable
const relayFriendDecisionRosterRefsTable = relaypolicy.FriendDecisionRosterRefsTable
const relayFriendDecisionLineageTable = relaypolicy.FriendDecisionLineageTable

var relayFriendDecisionEventFenceProjection = relayAuthorityRows{
	"preaccept-event-fences", `SELECT json_array(requester_id,request_id,event_digest,
		requester_device_id,recipient_id,request_digest,decision_head_digest,
		decision_origin_protocol,predecessor_head_digest,decision_epoch,
		audience_digest,scope_digest,audience_count,phase,receipts_root,receipt_count,evidence_json,committed_at_ms)
		FROM main.relay_friend_decision_event_fences WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id,event_digest`, true,
}

var relayFriendDecisionRosterPinsProjection = relayAuthorityRows{
	"preaccept-decision-roster-pins", `SELECT json_array(profile_id,roster_head,roster_proof_json)
		FROM main.relay_friend_decision_roster_pins WHERE relay_id=? AND generation_id=?
		ORDER BY profile_id,roster_head`, true,
}

var relayFriendDecisionRosterRefsProjection = relayAuthorityRows{
	"preaccept-decision-roster-refs", `SELECT json_array(requester_id,request_id,event_digest,
		decision_epoch,device_id,device_key,profile_id,roster_head,origin_protocol)
		FROM main.relay_friend_decision_roster_refs WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id,event_digest,decision_epoch,device_id,roster_head`, true,
}

var relayFriendDecisionLineageProjection = relayAuthorityRows{
	"preaccept-decision-lineage", `SELECT json_array(requester_id,request_id,request_digest,
		recipient_id,from_epoch,to_epoch,predecessor_head,successor_head,
		origin_protocol,predecessor_protocol,transfer_digest,requester_ack_digest,
		confirmation_digest,roster_head,intent_json,requester_ack_json,confirmation_json,proof_digest)
		FROM main.relay_friend_decision_lineage WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id,from_epoch`, true,
}

var relayFriendDecisionEvidenceBudgetProjection = relayAuthorityRows{
	"preaccept-decision-evidence-budget", `SELECT json_array(max_bytes,used_bytes,host_decision_digest)
		FROM main.relay_friend_decision_evidence_budget WHERE relay_id=? AND generation_id=?`, true,
}

var relayFriendDecisionSuccessorPreKeyProjection = relayAuthorityRows{
	"decision-successor-prekeys", `SELECT json_array(requester_id,request_id,request_digest,epoch,
		decision_head_digest,successor_device_id,requester_device_id,requester_grant_id,
		successor_grant_id,requester_roster_head,successor_roster_head,ec_prekey_id,pq_prekey_id,
		operation_id,expires_at_ms,revoked_at_ms)
		FROM main.relay_friend_decision_successor_prekeys WHERE relay_id=? AND generation_id=?
		ORDER BY requester_id,request_id,epoch,successor_device_id`, true,
}

var relayDeviceMailboxV2BudgetProjection = relayAuthorityRows{
	"device-mailbox-broker-budget-v2", `SELECT json_array(stream_id,max_records,max_bytes,
		payload_overhead_bytes,marker_bytes,host_decision_digest)
		FROM main.relay_device_mailbox_broker_budget_v2 WHERE relay_id=? AND generation_id=?`, true,
}

func relayFriendDecisionHeadTablePresent(ctx context.Context, tx *sql.Tx) (bool, error) {
	var kind string
	var strict bool
	err := tx.QueryRowContext(ctx, `SELECT type,strict FROM pragma_table_list
		WHERE schema='main' AND name=?`, relayFriendDecisionHeadTable).Scan(&kind, &strict)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != "table" || !strict {
		return false, errRelayServerAuthorityMismatch
	}
	return true, nil
}

func relayOpaqueAuthorityTables(ctx context.Context, tx *sql.Tx) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT lower(name),type,strict FROM pragma_table_list
		WHERE schema='main' AND name COLLATE NOCASE IN (?,?,?,?,?)`,
		relayOpaqueFriendCapabilityTable, relayOpaqueFriendEventTable, relayOpaqueFriendReceiptTable,
		relayOpaqueFriendEventReleasedTable, relayOpaqueFriendReceiptReleasedTable)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	present := make(map[string]bool, 5)
	for rows.Next() {
		var name, kind string
		var strict bool
		if err := rows.Scan(&name, &kind, &strict); err != nil {
			return false, err
		}
		if kind != "table" || !strict {
			return false, errRelayServerAuthorityMismatch
		}
		present[name] = true
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if present[relayOpaqueFriendCapabilityTable] != present[relayOpaqueFriendEventTable] ||
		present[relayOpaqueFriendCapabilityTable] != present[relayOpaqueFriendReceiptTable] ||
		present[relayOpaqueFriendCapabilityTable] != present[relayOpaqueFriendEventReleasedTable] ||
		present[relayOpaqueFriendCapabilityTable] != present[relayOpaqueFriendReceiptReleasedTable] {
		return false, errRelayServerAuthorityMismatch
	}
	return present[relayOpaqueFriendCapabilityTable], nil
}

func relayOptionalAuthorityTables(ctx context.Context, tx *sql.Tx) (map[string]bool, error) {
	args := make([]any, 0, len(relayOptionalAuthorityProjection))
	for _, projection := range relayOptionalAuthorityProjection {
		args = append(args, projection.table)
	}
	params := strings.Repeat("?,", len(args)-1) + "?"
	rows, err := tx.QueryContext(ctx, `
		SELECT lower(name), type, strict FROM pragma_table_list
		WHERE schema='main' AND name COLLATE NOCASE IN (`+params+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	present := make(map[string]bool, len(args))
	for rows.Next() {
		var table, kind string
		var strict bool
		if err := rows.Scan(&table, &kind, &strict); err != nil {
			return nil, err
		}
		if kind != "table" || !strict {
			return nil, errRelayServerAuthorityMismatch
		}
		present[table] = true
	}
	return present, rows.Err()
}

func (authority relayAuthorityDatabase) authorityDigest(ctx context.Context, tx *sql.Tx) (string, error) {
	protocol := authority.protocol
	if protocol == 0 {
		protocol = 3
	}
	return authority.authorityDigestForProtocol(ctx, tx, protocol)
}

// The v4 projection is reserved for a future exact Host floor transition.
// No live issuer or mailbox selects it until both Host implementations and
// installed Server artifacts can reject v3 downgrades.
func (authority relayAuthorityDatabase) authorityDigestForProtocol(ctx context.Context, tx *sql.Tx,
	protocol int) (string, error) {
	return authority.authorityDigestWithPreacceptPlan(ctx, tx, protocol, false)
}

// Compute the exact v4 successor before any schema write. The stopped Host
// may inspect this plan, but only a separate prepared transition may commit it.
func (authority relayAuthorityDatabase) authorityDigestWithPreacceptPlan(ctx context.Context, tx *sql.Tx,
	protocol int, preacceptPlan bool) (string, error) {
	if !authority.valid() || tx == nil {
		return "", errRelayServerAuthorityMismatch
	}
	if (protocol < 3 || protocol > 8) || (preacceptPlan && protocol == 3) {
		return "", errRelayServerAuthorityMismatch
	}
	if protocol == 7 && preacceptPlan {
		if authority.f7Plan == nil {
			return "", errRelayServerAuthorityMismatch
		}
		digest, err := relaypolicy.DeviceMailboxBudgetSplitDigest(authority.scope, *authority.f7Plan)
		if err != nil || digest != authority.f7Plan.DecisionDigest {
			return "", errRelayServerAuthorityMismatch
		}
	}
	opaque, err := relayOpaqueAuthorityTables(ctx, tx)
	wantOpaque := protocol >= 4 && !(protocol == 4 && preacceptPlan)
	if err != nil || opaque != wantOpaque {
		return "", errors.Join(errRelayServerAuthorityMismatch, err)
	}
	decisionTable, err := relayFriendDecisionHeadTablePresent(ctx, tx)
	if err != nil || decisionTable != (protocol >= 5 && !(protocol == 5 && preacceptPlan)) {
		return "", errors.Join(errRelayServerAuthorityMismatch, err)
	}
	successorTable, err := relayStrictRouteTablePresent(ctx, tx, relayFriendDecisionSuccessorPreKeyTable)
	if err != nil || successorTable != (protocol >= 6 && !(protocol == 6 && preacceptPlan)) {
		return "", errors.Join(errRelayServerAuthorityMismatch, err)
	}
	fenceTable, err := relayStrictRouteTablePresent(ctx, tx, relayFriendDecisionEventFenceTable)
	if err != nil || fenceTable != (protocol >= 7 && !(protocol == 7 && preacceptPlan)) {
		return "", errors.Join(errRelayServerAuthorityMismatch, err)
	}
	lineageTable, err := relayStrictRouteTablePresent(ctx, tx, relayFriendDecisionLineageTable)
	if err != nil || lineageTable != (protocol >= 7 && !(protocol == 7 && preacceptPlan)) {
		return "", errors.Join(errRelayServerAuthorityMismatch, err)
	}
	v2BudgetTable, err := relayStrictRouteTablePresent(ctx, tx, relayDeviceMailboxV2BudgetTable)
	if err != nil || (protocol >= 7 && !v2BudgetTable && !(protocol == 7 && preacceptPlan)) {
		return "", errors.Join(errRelayServerAuthorityMismatch, err)
	}
	markerTable, err := relayStrictRouteTablePresent(ctx, tx, relaypolicy.FriendDecisionV7LeaseMarkerTable)
	if err != nil || markerTable != (protocol == 8 && !preacceptPlan) {
		return "", errors.Join(errRelayServerAuthorityMismatch, err)
	}
	if protocol >= 4 {
		var schema int
		expected := 2
		if protocol == 5 {
			expected = 3
		}
		if protocol == 6 {
			expected = 4
		}
		if protocol == 7 {
			expected = 5
		}
		if protocol == 8 {
			expected = 6
		}
		if preacceptPlan && protocol == 4 {
			expected = 1
		}
		if preacceptPlan && protocol == 5 {
			expected = 2
		}
		if preacceptPlan && protocol == 6 {
			expected = 3
		}
		if preacceptPlan && protocol == 7 {
			expected = 4
		}
		if preacceptPlan && protocol == 8 {
			expected = 5
		}
		if err := tx.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil || schema != expected {
			return "", errors.Join(errRelayServerAuthorityMismatch, err)
		}
	}
	digest := sha256.New()
	writeFrame := func(fields ...string) error {
		frame, err := signatureFrame(fields...)
		if err == nil {
			digest.Write(frame)
		}
		return err
	}
	domain := "pawtalk-relay-server-authority-prototype-v1"
	if protocol == 4 {
		// v4 with durable release tombstones is incompatible with earlier
		// unpublished v4 ledgers. An older binary computes the old domain and
		// cannot match this Host head even before the first release.
		domain = "pawtalk-relay-server-authority-preaccept-release-v3"
	} else if protocol == 5 {
		domain = "pawtalk-relay-server-authority-decision-head-v1"
	} else if protocol == 6 {
		domain = "pawtalk-relay-server-authority-successor-prekey-v1"
	} else if protocol == 7 {
		domain = "pawtalk-relay-server-authority-device-mailbox-split-v1"
	} else if protocol == 8 {
		domain = "pawtalk-relay-server-authority-f7-holder-lease-v1"
	}
	if err := writeFrame(domain, authority.scope.RelayID, authority.scope.GenerationID); err != nil {
		return "", err
	}
	remaining := authority.maxRows
	project := func(projection relayAuthorityRows, optional bool, budget *int) error {
		if !optional {
			if err := writeFrame("table", projection.label); err != nil {
				return err
			}
		}
		args := make([]any, 0, 3)
		if projection.scoped {
			args = append(args, authority.scope.RelayID, authority.scope.GenerationID)
		}
		args = append(args, int64(*budget)+1)
		rows, err := tx.QueryContext(ctx, projection.query+" LIMIT ?", args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if *budget == 0 {
				return errRelayServerAuthorityMismatch
			}
			if optional {
				if err := writeFrame("table", projection.label); err != nil {
					return err
				}
				optional = false
			}
			*budget -= 1
			var row string
			if err := rows.Scan(&row); err != nil {
				return err
			}
			if err := writeFrame("row", row); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	for _, projection := range relayAuthorityProjection {
		if preacceptPlan && projection.label == "schema" {
			next := 2
			if protocol == 5 {
				next = 3
			} else if protocol == 6 {
				next = 4
			} else if protocol == 7 {
				next = 5
			} else if protocol == 8 {
				next = 6
			}
			projection.query = fmt.Sprintf(`SELECT json_array(id,%d) FROM main.relay_policy_schema ORDER BY id`, next)
		}
		if err := project(projection, false, &remaining); err != nil {
			return "", err
		}
	}
	present, err := relayOptionalAuthorityTables(ctx, tx)
	if err != nil {
		return "", err
	}
	if present[relayDirectPairPredecessorTable] != present[relayDirectPairReauthTable] {
		return "", errRelayServerAuthorityMismatch
	}
	// A full ordinary ledger cannot prevent the first revocation of a profile.
	// The separate moderation ledger is bounded by the same configured ceiling.
	banRemaining := authority.maxRows
	invitationRemaining := authority.maxRows
	inactivityRemaining := authority.maxRows
	candidateRemaining := authority.maxRows
	for _, projection := range relayOptionalAuthorityProjection {
		if !present[projection.table] {
			continue
		}
		if protocol == 7 && preacceptPlan && projection.table == relayDeviceMailboxBudgetTable {
			projection.rows = relayPlannedBudgetProjection(projection.rows.label, authority.f7Plan.NextV1, "")
		}
		budget := &remaining
		lifecycleRemaining := 1
		switch projection.table {
		case relaypolicy.ProfileBanTable:
			budget = &banRemaining
		case relayInvitationTable:
			budget = &invitationRemaining
		case relayInactiveRevocationTable:
			budget = &inactivityRemaining
		case relayCandidateConsentTable:
			budget = &candidateRemaining
		case relayIntakeModeTable, relayInactivityCoverageTable, relayOperatorLifetimeTable:
			budget = &lifecycleRemaining
		}
		if err := project(projection.rows, true, budget); err != nil {
			return "", err
		}
		if projection.table == relayDirectConsentOfferTable {
			needed, err := countRelayConsentOfferHeadroom(ctx, tx, authority.scope)
			if err != nil || needed > int64(remaining) {
				return "", errors.Join(errRelayServerAuthorityMismatch, err)
			}
			remaining -= int(needed)
		}
	}
	if protocol >= 4 && !(protocol == 4 && preacceptPlan) {
		for _, projection := range relayOpaqueFriendAuthorityProjection {
			if err := project(projection, true, &remaining); err != nil {
				return "", err
			}
		}
	}
	if protocol >= 5 && !(protocol == 5 && preacceptPlan) {
		if err := project(relayFriendDecisionHeadAuthorityProjection, true, &remaining); err != nil {
			return "", err
		}
	}
	if protocol >= 6 && !(protocol == 6 && preacceptPlan) {
		if err := project(relayFriendDecisionSuccessorPreKeyProjection, true, &remaining); err != nil {
			return "", err
		}
	}
	if protocol >= 7 && !(protocol == 7 && preacceptPlan) {
		if err := project(relayFriendDecisionEventFenceProjection, true, &remaining); err != nil {
			return "", err
		}
		if err := project(relayFriendDecisionRosterPinsProjection, true, &remaining); err != nil {
			return "", err
		}
		if err := project(relayFriendDecisionRosterRefsProjection, true, &remaining); err != nil {
			return "", err
		}
		if err := project(relayFriendDecisionLineageProjection, true, &remaining); err != nil {
			return "", err
		}
		if err := project(relayFriendDecisionEvidenceBudgetProjection, false, &remaining); err != nil {
			return "", err
		}
	} else if protocol == 7 && preacceptPlan {
		planned := relayAuthorityRows{"preaccept-decision-evidence-budget",
			fmt.Sprintf(`SELECT json_array(%d,0,CAST(x'%x' AS TEXT))`,
				authority.f7Plan.AuthorityEvidenceBytes, []byte(authority.f7Plan.DecisionDigest)), false}
		if err := project(planned, false, &remaining); err != nil {
			return "", err
		}
	}
	if protocol >= 7 && !(protocol == 7 && preacceptPlan) {
		if err := project(relayDeviceMailboxV2BudgetProjection, false, &remaining); err != nil {
			return "", err
		}
	} else if protocol == 7 && preacceptPlan {
		projection := relayPlannedBudgetProjection(relayDeviceMailboxV2BudgetProjection.label,
			authority.f7Plan.V2, authority.f7Plan.DecisionDigest)
		if err := project(projection, false, &remaining); err != nil {
			return "", err
		}
	}
	if protocol == 8 {
		projection := relayFriendDecisionV7LeaseMarkerProjection
		if preacceptPlan {
			projection.query = `SELECT json_array('') WHERE 0`
			projection.scoped = false
		}
		if err := project(projection, false, &remaining); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// current must use the same writer snapshot as a protected Relay action.
func (authority relayAuthorityDatabase) current(ctx context.Context, tx *sql.Tx) (relayHostAuthorityHead, error) {
	var head relayHostAuthorityHead
	if !authority.valid() || tx == nil {
		return head, errRelayServerAuthorityMismatch
	}
	err := tx.QueryRowContext(ctx, `SELECT revision,operation,digest FROM relay_server_authority
		WHERE id=1 AND relay_id=? AND generation_id=?`, authority.scope.RelayID, authority.scope.GenerationID).
		Scan(&head.Revision, &head.Operation, &head.Digest)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !head.valid()) {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	digest, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	if digest != head.Digest {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	return head, nil
}

// installGenesis is called only after explicit host provisioning for an unused
// authority slot. Existing authority must be retired before a generation reset;
// approving the digest of old grants cannot install a new genesis.
func (authority relayAuthorityDatabase) installGenesis(ctx context.Context, tx *sql.Tx, approved relayHostAuthorityHead) error {
	if !approved.valid() || approved.Revision != 1 {
		return errRelayServerAuthorityMismatch
	}
	digest, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		return err
	}
	if digest != approved.Digest {
		return errRelayServerAuthorityMismatch
	}
	if err := requirePristineRelayState(ctx, tx); err != nil {
		return err
	}
	return authority.insertGenesisHead(ctx, tx, approved)
}

// The caller must first verify the complete genesis projection in this writer.
func (authority relayAuthorityDatabase) insertGenesisHead(ctx context.Context, tx *sql.Tx, approved relayHostAuthorityHead) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO relay_server_authority (id,relay_id,generation_id,revision,operation,digest)
		VALUES (1,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
		authority.scope.RelayID, authority.scope.GenerationID, approved.Revision, approved.Operation, approved.Digest)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return errRelayServerAuthorityMismatch
	}
	return err
}

func requirePristineRelayState(ctx context.Context, tx *sql.Tx) error {
	return requirePristineRelayStateWithPolicy(ctx, tx, false)
}

func requirePristineRelayStateWithPolicy(ctx context.Context, tx *sql.Tx, allowDenyPolicy bool) error {
	var existingAuthority bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM relay_admission_grants
			UNION ALL SELECT 1 FROM relay_community_memberships
			UNION ALL SELECT 1 FROM relay_membership_revocations
			UNION ALL SELECT 1 FROM relay_friend_codes
			UNION ALL SELECT 1 FROM relay_friend_code_uses
			UNION ALL SELECT 1 FROM relay_friend_request_reservations
			UNION ALL SELECT 1 FROM relay_friend_request_publications
			UNION ALL SELECT 1 FROM relay_session_rosters
		)`).Scan(&existingAuthority)
	if err != nil {
		return err
	}
	if existingAuthority {
		return errRelayServerAuthorityMismatch
	}
	// Older qualified databases can predate the additive device mailbox tables.
	for _, table := range slices.Concat(relayOptionalMailboxTables, []string{relaypolicy.ProfileBanTable}) {
		if allowDenyPolicy && table == relaypolicy.ProfileBanTable {
			continue
		}
		present, err := relayResetTableExists(ctx, tx, table)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM main."+table+")").Scan(&existingAuthority); err != nil {
			return err
		}
		if existingAuthority {
			return errRelayServerAuthorityMismatch
		}
	}
	return nil
}

// A mutation must be deterministic for its captured input, including times,
// and must perform only work inside the supplied SQLite transaction.
type relayAuthorityMutation func(context.Context, *sql.Tx) error

func (authority relayAuthorityDatabase) stage(ctx context.Context, tx *sql.Tx, predecessor relayHostAuthorityHead,
	operation string, mutate relayAuthorityMutation) (relayHostAuthorityHead, error) {
	if !predecessor.valid() || predecessor.Revision == relayHostSafeInteger ||
		!validHexID(operation, 64) || operation == predecessor.Operation || mutate == nil {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	current, err := authority.current(ctx, tx)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	if current != predecessor {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	if err := mutate(ctx, tx); err != nil {
		return relayHostAuthorityHead{}, err
	}
	digest, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	return relayHostAuthorityHead{Revision: predecessor.Revision + 1, Operation: operation, Digest: digest}, nil
}

// plan executes a deterministic mutation speculatively. The Server must not
// send the proposed head to Manager until the local rollback succeeds.
func (authority relayAuthorityDatabase) plan(ctx context.Context, predecessor relayHostAuthorityHead,
	operation string, mutate relayAuthorityMutation) (relayHostAuthorityHead, error) {
	if !authority.valid() {
		return relayHostAuthorityHead{}, errRelayServerAuthorityMismatch
	}
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	defer tx.Rollback()
	next, err := authority.stage(ctx, tx, predecessor, operation, mutate)
	if err != nil {
		return relayHostAuthorityHead{}, err
	}
	if err := tx.Rollback(); err != nil {
		return relayHostAuthorityHead{}, err
	}
	return next, nil
}

// commitPrepared is called only under the runtime generation fence after an
// independently authenticated Manager PREPARED decision for these exact heads.
// It owns the writer transaction: any failure rolls back data and checkpoint.
func (authority relayAuthorityDatabase) commitPrepared(ctx context.Context, predecessor, prepared relayHostAuthorityHead,
	mutate relayAuthorityMutation) error {
	if !authority.valid() || !prepared.valid() || prepared.Revision != predecessor.Revision+1 {
		return errRelayServerAuthorityMismatch
	}
	tx, err := beginCommunityDisclosure(ctx, authority.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	next, err := authority.stage(ctx, tx, predecessor, prepared.Operation, mutate)
	if err != nil {
		return err
	}
	if next != prepared {
		return errRelayServerAuthorityMismatch
	}
	result, err := tx.ExecContext(ctx, `UPDATE relay_server_authority SET revision=?, operation=?, digest=?
		WHERE id=1 AND relay_id=? AND generation_id=? AND revision=? AND operation=? AND digest=?`,
		next.Revision, next.Operation, next.Digest, authority.scope.RelayID, authority.scope.GenerationID,
		predecessor.Revision, predecessor.Operation, predecessor.Digest)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errRelayServerAuthorityMismatch
	}
	return commitCommunityDisclosure(ctx, authority.db, tx)
}

func (authority relayAuthorityDatabase) verifyHost(ctx context.Context, tx *sql.Tx, runtime *relaySessionRuntime,
	project string, observation verifiedRelayHostObservation) error {
	if runtime == nil || runtime.store == nil || runtime.store.db != authority.db || runtime.scope != authority.scope {
		return errRelayServerAuthorityMismatch
	}
	head, err := authority.current(ctx, tx)
	if err != nil {
		return err
	}
	if !runtime.matchesHostObservation(project, head, observation) {
		return errRelayHostObservationDenied
	}
	return nil
}
