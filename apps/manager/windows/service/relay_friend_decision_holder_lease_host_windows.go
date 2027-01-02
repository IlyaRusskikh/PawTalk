//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"pawtalk/manager-host/relayfloor"
)

// The v7 holder lease must remain closed until the distinct per-holder Host
// budget, current Server capability ledger and native privacy gates pass.
const windowsFriendDecisionHolderLeaseQualified = false

func (owner *windowsRelayResidentOwner) handleFriendDecisionHolderLeaseHost(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if !windowsFriendDecisionHolderLeaseQualified || owner == nil || active == nil ||
		active.session == nil || ctx == nil || ctx.Err() != nil || live == nil || !live() ||
		!bytes.HasPrefix(raw, []byte(`{"operation":"friend-decision-holder-lease-v7",`)) {
		return nil, errWindowsFriendDecisionHost
	}
	var envelope struct {
		Operation string          `json:"operation"`
		Request   json.RawMessage `json:"request"`
	}
	if rejectDuplicateJSON(raw) != nil || !windowsRelayMigrationExactObject(raw, "operation", "request") ||
		json.Unmarshal(raw, &envelope) != nil ||
		envelope.Operation != "friend-decision-holder-lease-v7" {
		return nil, errWindowsFriendDecisionHost
	}
	session := active.session
	session.mu.Lock()
	issued, binding, secret := session.issued, session.binding, session.secret
	session.mu.Unlock()
	if !issued || secret == [32]byte{} {
		return nil, errWindowsFriendDecisionHost
	}
	request, err := parseWindowsFriendDecisionHolderLeaseRequest(envelope.Request, binding, secret, time.Now().UnixMilli())
	if err != nil || !live() {
		return nil, errWindowsFriendDecisionHost
	}
	lock, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer lock.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lock.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(owner.root)
	floor, decodeErr := relayfloor.Decode(snapshot.raw)
	if err != nil || decodeErr != nil || snapshot.state != windowsRelayFloorClean ||
		floor.MinimumProtocol != 8 || floor.Project != binding.Project ||
		floor.Authority.RelayID != binding.RelayID || floor.Authority.Generation != binding.Generation ||
		floor.Authority.Pending != nil || floor.Authority.Quarantined != nil ||
		floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil ||
		floor.Authority.Committed != windowsRelayMigrationFloorHead(request.Head) {
		return nil, errWindowsFriendDecisionHost
	}
	key, err := readWindowsRelayFloorHostKey(dir, owner.root)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer clear(key[:])
	marker, markerErr := readWindowsRelayV2BudgetMarkerHeld(lock, key)
	checkpoint, checkpointErr := readWindowsRelayV2BrokerCheckpointHeld(lock, key)
	f7Marker, f7Err := readWindowsRelayProtocolMigrationMarkerHeld(lock,
		windowsRelayF7LeaseMarkerMigration, key)
	if markerErr != nil || checkpointErr != nil || marker == nil || checkpoint == nil ||
		f7Err != nil || f7Marker == nil || f7Marker.F7Budget == nil ||
		!windowsRelayMigrationEvidenceInLineage(snapshot, *f7Marker) ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lock, dir, owner.root, snapshot, floor) != nil ||
		!windowsRelayV2BudgetEvidenceInLineage(snapshot, *marker) ||
		!windowsRelayV2BrokerCheckpointMatchesMarker(*checkpoint, *marker) ||
		!active.consumeWindowsRelayV2BrokerStatus(binding, request.Head, checkpoint.PhysicalDigest) ||
		active.host == nil || !active.host.matchesPinnedProcess() {
		return nil, errWindowsFriendDecisionHost
	}
	lineage := windowsFriendDecisionLineage{PredecessorHead: marker.Predecessor,
		TransitionHead: marker.Successor, ApprovalDigest: marker.ApprovalDigest}
	if !lineage.valid(request.Head) {
		return nil, errWindowsFriendDecisionHost
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lock, binding.Project, binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer clear(policy.key[:])
	if policy.state["pending"] != nil || !windowsRelayMigrationPolicyMatches(policy.state["head"], request.Head) {
		return nil, errWindowsFriendDecisionHost
	}
	policyRaw, err := policy.encode()
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	identity, err := localWindowsRelaySystem()
	if err != nil || !live() {
		return nil, errWindowsFriendDecisionHost
	}
	worker, err := active.verifyFriendDecisionHolderSnapshot(ctx, request, time.Now().UnixMilli())
	if err != nil || !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsFriendDecisionHost
	}
	budget, ok := f7Marker.F7Budget.forAudience(worker.AudienceCount)
	if !ok {
		return nil, errWindowsFriendDecisionHost
	}
	freshFloor, err := dir.readHostVerifiedSnapshot(owner.root)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	freshPolicy, err := readWindowsRelayDenyPolicyDocument(lock, binding.Project, binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer clear(freshPolicy.key[:])
	freshPolicyRaw, err := freshPolicy.encode()
	if err != nil || !windowsFriendDecisionHostSnapshotsUnchanged(snapshot, freshFloor, policyRaw, freshPolicyRaw) ||
		!live() || ctx.Err() != nil {
		return nil, errWindowsFriendDecisionHost
	}
	seed, err := windowsCommunityDisclosureReadIssuer(lock.control, identity)
	if err != nil {
		return nil, errWindowsFriendDecisionHost
	}
	defer clear(seed)
	now := time.Now()
	until := min(worker.ExpiresAtMS, now.UnixMilli()+30000)
	artifact := windowsFriendDecisionHolderLease{Schema: 1, Scope: request.Scope, Head: request.Head,
		Lineage: lineage, Decision: worker.Decision, Holder: worker.Holder,
		Budget:           budget,
		CapabilityDigest: request.CapabilityDigest, ClientNonce: request.ClientNonce,
		IssuedAtMS: now.UnixMilli(), ExpiresAtMS: until}
	signed, err := signWindowsFriendDecisionHolderLease(artifact, seed, now)
	if err != nil || !live() || ctx.Err() != nil || time.Now().UnixMilli() >= request.ExpiresAtMS {
		return nil, errWindowsFriendDecisionHost
	}
	return windowsFriendDecisionHolderLeaseResponse(request, signed, secret)
}
