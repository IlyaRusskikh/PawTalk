//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"pawtalk/manager-host/relayfloor"
)

// The live read is a qualification prototype. It never issues a Host
// attestation or authorizes delivery until Server, SCM and issuer gates pass.
const windowsFriendEventFenceHostReadQualified = false

func windowsFriendEventFenceLineageMatches(marker *windowsRelayV2BudgetMigrationMarker,
	lineage windowsFriendDecisionLineage) bool {
	return marker != nil && marker.Predecessor == lineage.PredecessorHead &&
		marker.Successor == lineage.TransitionHead && marker.ApprovalDigest == lineage.ApprovalDigest
}

func (active *windowsRelayPinnedCommunitySession) windowsFriendEventFenceBrokerReady(
	binding windowsRelayWorkerBinding, head windowsRelayAuthorityHead, physical string, nowMS int64) bool {
	if active == nil {
		return false
	}
	active.brokerStatusMu.Lock()
	defer active.brokerStatusMu.Unlock()
	ready := active.brokerReady
	return ready != nil && ready.binding == binding && ready.head == head &&
		ready.physicalDigest == physical && nowMS < ready.expires
}

func (owner *windowsRelayResidentOwner) qualifyWindowsFriendEventFenceHost(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, request windowsFriendEventFenceFrame,
	live func() bool, consumeBroker bool) error {
	if owner == nil || active == nil || active.session == nil || ctx == nil || ctx.Err() != nil ||
		live == nil || !live() || !active.live() || active.host == nil ||
		!active.host.matchesPinnedProcess() || owner.communityCurrent.Load() != active ||
		active.plan.binding != request.Binding {
		return errWindowsFriendEventFence
	}
	physical, err := owner.readWindowsRelayV2BrokerHostState(ctx, active, request.Binding,
		request.Head, live)
	if err != nil {
		return errWindowsFriendEventFence
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return errWindowsFriendEventFence
	}
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return errWindowsFriendEventFence
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(owner.root)
	floor, decodeErr := relayfloor.Decode(snapshot.raw)
	if err != nil || decodeErr != nil || snapshot.state != windowsRelayFloorClean ||
		floor.Schema != 2 || floor.MinimumProtocol != 8 ||
		!windowsRelayF7LeaseMarkerStartupQualified || floor.Project != request.Binding.Project ||
		floor.Authority.RelayID != request.Binding.RelayID ||
		floor.Authority.Generation != request.Binding.Generation ||
		floor.Authority.Committed != windowsRelayMigrationFloorHead(request.Head) ||
		floor.Authority.Pending != nil || floor.Authority.Quarantined != nil ||
		floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, owner.root, snapshot, floor) != nil {
		return errWindowsFriendEventFence
	}
	key, err := readWindowsRelayFloorHostKey(dir, owner.root)
	if err != nil {
		return errWindowsFriendEventFence
	}
	defer clear(key[:])
	marker, markerErr := readWindowsRelayV2BudgetMarkerHeld(lease, key)
	checkpoint, checkpointErr := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
	f7Marker, f7Err := readWindowsRelayProtocolMigrationMarkerHeld(lease,
		windowsRelayF7LeaseMarkerMigration, key)
	if markerErr != nil || checkpointErr != nil || marker == nil || checkpoint == nil ||
		f7Err != nil || f7Marker == nil ||
		!windowsRelayMigrationEvidenceInLineage(snapshot, *f7Marker) ||
		!windowsFriendEventFenceLineageMatches(marker, request.Lineage) ||
		!windowsRelayV2BudgetEvidenceInLineage(snapshot, *marker) ||
		!windowsRelayV2BrokerCheckpointMatchesMarker(*checkpoint, *marker) ||
		checkpoint.PhysicalDigest != physical ||
		checkpoint.ImageSHA256 != hex.EncodeToString(active.plan.imageSHA256[:]) {
		return errWindowsFriendEventFence
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lease, request.Binding.Project,
		request.Binding.RelayID, request.Binding.Generation)
	if err != nil {
		return errWindowsFriendEventFence
	}
	defer clear(policy.key[:])
	if policy.state["pending"] != nil ||
		!windowsRelayMigrationPolicyMatches(policy.state["head"], request.Head) ||
		!live() || !active.live() || !active.host.matchesPinnedProcess() || ctx.Err() != nil {
		return errWindowsFriendEventFence
	}
	if consumeBroker {
		if !active.consumeWindowsRelayV2BrokerStatus(request.Binding, request.Head, physical) {
			return errWindowsFriendEventFence
		}
	} else {
		if !active.windowsFriendEventFenceBrokerReady(request.Binding, request.Head,
			physical, time.Now().UnixMilli()) {
			return errWindowsFriendEventFence
		}
	}
	return nil
}

func (owner *windowsRelayResidentOwner) handleWindowsFriendEventFenceBegin(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if !windowsFriendEventFenceHostReadQualified || active == nil || active.session == nil {
		return nil, errWindowsFriendEventFence
	}
	active.session.mu.Lock()
	issued, binding, secret := active.session.issued, active.session.binding, active.session.secret
	active.session.mu.Unlock()
	if !issued || secret == [32]byte{} {
		return nil, errWindowsFriendEventFence
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil || challenge == [32]byte{} {
		return nil, errWindowsFriendEventFence
	}
	response, pending, err := windowsFriendEventFenceLiveBegin(raw, binding, secret,
		time.Now().UnixMilli(), hex.EncodeToString(challenge[:]))
	if err != nil || owner.qualifyWindowsFriendEventFenceHost(ctx, active, pending.begin, live, false) != nil {
		return nil, errWindowsFriendEventFence
	}
	active.eventFenceMu.Lock()
	defer active.eventFenceMu.Unlock()
	if active.eventFencePending != nil && active.eventFencePending.active &&
		time.Now().UnixMilli() < active.eventFencePending.deadline {
		return nil, errWindowsFriendEventFence
	}
	if time.Now().UnixMilli() >= pending.deadline || live == nil || !live() ||
		!active.host.matchesPinnedProcess() || ctx.Err() != nil {
		return nil, errWindowsFriendEventFence
	}
	active.eventFencePending = pending
	return response, nil
}

func (owner *windowsRelayResidentOwner) handleWindowsFriendEventFenceFinish(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if !windowsFriendEventFenceHostReadQualified || active == nil || active.session == nil {
		return nil, errWindowsFriendEventFence
	}
	active.session.mu.Lock()
	issued, binding, secret := active.session.issued, active.session.binding, active.session.secret
	active.session.mu.Unlock()
	if !issued || secret == [32]byte{} {
		return nil, errWindowsFriendEventFence
	}
	active.eventFenceMu.Lock()
	pending := active.eventFencePending
	active.eventFencePending = nil // one-use even on malformed finish or lost reply
	active.eventFenceMu.Unlock()
	response, proof, err := windowsFriendEventFenceLiveFinish(raw, pending, secret,
		time.Now().UnixMilli())
	if err != nil || proof.Binding != binding ||
		owner.qualifyWindowsFriendEventFenceHost(ctx, active, proof, live, true) != nil ||
		time.Now().UnixMilli() >= proof.ExpiresAtMS || live == nil || !live() ||
		!active.host.matchesPinnedProcess() || ctx.Err() != nil {
		return nil, errWindowsFriendEventFence
	}
	return owner.signWindowsFriendEventFenceCompletedResult(ctx, active, proof, response, secret, live)
}
