//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"pawtalk/manager-host/relayfloor"
)

type windowsRelayV2BrokerStatusPending struct {
	binding   windowsRelayWorkerBinding
	head      windowsRelayAuthorityHead
	nonce     string
	challenge string
	issued    int64
	expires   int64
}

type windowsRelayV2BrokerStatusReady struct {
	binding        windowsRelayWorkerBinding
	head           windowsRelayAuthorityHead
	physicalDigest string
	expires        int64
}

// Every status exchange reads current authenticated F and immutable physical
// checkpoint. No historical receipt is accepted as evidence of live health.
func (owner *windowsRelayResidentOwner) readWindowsRelayV2BrokerHostState(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, binding windowsRelayWorkerBinding,
	head windowsRelayAuthorityHead, live func() bool) (string, error) {
	if owner == nil || active == nil || ctx == nil || ctx.Err() != nil || live == nil ||
		!live() || !active.live() || active.host == nil || !active.host.matchesPinnedProcess() ||
		owner.communityCurrent.Load() != active || active.plan.binding.Project != binding.Project ||
		active.plan.binding.RelayID != binding.RelayID ||
		active.plan.binding.Generation != binding.Generation ||
		!head.valid() {
		return "", errWindowsRelayV2BudgetPolicy
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	defer lease.close()
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(owner.root)
	floor, decodeErr := relayfloor.Decode(snapshot.raw)
	if err != nil || decodeErr != nil || snapshot.state != windowsRelayFloorClean ||
		floor.Schema != 2 || (floor.MinimumProtocol != 7 &&
		!(floor.MinimumProtocol == 8 && windowsRelayF7LeaseMarkerStartupQualified)) ||
		floor.Project != binding.Project ||
		floor.Authority.RelayID != binding.RelayID ||
		floor.Authority.Generation != binding.Generation ||
		floor.Authority.Committed != windowsRelayMigrationFloorHead(head) ||
		floor.Authority.Pending != nil || floor.Authority.Quarantined != nil ||
		floor.Authority.Reset != nil || floor.Authority.GenesisAvailable != nil ||
		verifyWindowsRelayProtocolMigrationEvidenceHeld(lease, dir, owner.root, snapshot, floor) != nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	key, err := readWindowsRelayFloorHostKey(dir, owner.root)
	if err != nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	defer clear(key[:])
	checkpoint, err := readWindowsRelayV2BrokerCheckpointHeld(lease, key)
	if err != nil || checkpoint == nil || checkpoint.Project != binding.Project ||
		checkpoint.RelayID != binding.RelayID || checkpoint.Generation != binding.Generation ||
		checkpoint.ImageSHA256 != hex.EncodeToString(active.plan.imageSHA256[:]) {
		return "", errWindowsRelayV2BudgetPolicy
	}
	policy, err := readWindowsRelayDenyPolicyDocument(lease, binding.Project,
		binding.RelayID, binding.Generation)
	if err != nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	defer clear(policy.key[:])
	if policy.state["pending"] != nil || !windowsRelayMigrationPolicyMatches(policy.state["head"], head) ||
		!live() || !active.live() || !active.host.matchesPinnedProcess() || ctx.Err() != nil {
		return "", errWindowsRelayV2BudgetPolicy
	}
	return checkpoint.PhysicalDigest, nil
}

func (owner *windowsRelayResidentOwner) handleWindowsRelayV2BrokerStatusBegin(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if active == nil || active.session == nil || ctx == nil || ctx.Err() != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	active.session.mu.Lock()
	issued, binding, secret := active.session.issued, active.session.binding, active.session.secret
	active.session.mu.Unlock()
	if !issued {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	now := time.Now().UnixMilli()
	request, err := decodeWindowsRelayV2BrokerStatusBegin(raw, binding, secret, now)
	if err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	if _, err := owner.readWindowsRelayV2BrokerHostState(ctx, active, binding, request.Head, live); err != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	now = time.Now().UnixMilli()
	active.brokerStatusMu.Lock()
	defer active.brokerStatusMu.Unlock()
	if active.brokerPending != nil && now < active.brokerPending.expires {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil || challenge == [32]byte{} {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	deadline := min(request.ExpiresAtMS, now+5000)
	if deadline <= now {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	value := hex.EncodeToString(challenge[:])
	response, err := makeWindowsRelayV2BrokerStatusBeginReceipt(request, value, deadline, secret)
	if err != nil || live == nil || !live() || !active.host.matchesPinnedProcess() {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	active.brokerPending = &windowsRelayV2BrokerStatusPending{binding: binding,
		head: request.Head, nonce: request.Nonce, challenge: value,
		issued: request.IssuedAtMS, expires: deadline}
	active.brokerReady = nil
	return response, nil
}

func (owner *windowsRelayResidentOwner) handleWindowsRelayV2BrokerStatusFinish(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool) ([]byte, error) {
	if active == nil || active.session == nil || ctx == nil || ctx.Err() != nil {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	active.session.mu.Lock()
	issued, binding, secret := active.session.issued, active.session.binding, active.session.secret
	active.session.mu.Unlock()
	if !issued {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	active.brokerStatusMu.Lock()
	pending := active.brokerPending
	active.brokerPending = nil // finish consumes the one-use challenge, including on failure
	active.brokerReady = nil
	active.brokerStatusMu.Unlock()
	now := time.Now().UnixMilli()
	request, err := decodeWindowsRelayV2BrokerStatusFinish(raw, binding, secret, now)
	if err != nil || pending == nil || pending.binding != binding || pending.head != request.Head ||
		pending.nonce != request.Nonce || pending.challenge != request.Challenge ||
		pending.issued != request.IssuedAtMS || pending.expires != request.ExpiresAtMS ||
		now >= pending.expires {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	physical, err := owner.readWindowsRelayV2BrokerHostState(ctx, active, binding, request.Head, live)
	if err != nil || physical != request.PhysicalDigest {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	response, err := makeWindowsRelayV2BrokerStatusFinishReceipt(request, secret)
	if err != nil || live == nil || !live() || !active.host.matchesPinnedProcess() {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	active.brokerStatusMu.Lock()
	defer active.brokerStatusMu.Unlock()
	if active.brokerPending != nil || time.Now().UnixMilli() >= pending.expires {
		return nil, errWindowsRelayV2BudgetPolicy
	}
	active.brokerReady = &windowsRelayV2BrokerStatusReady{binding: binding, head: request.Head,
		physicalDigest: physical, expires: pending.expires}
	return response, nil
}

func (active *windowsRelayPinnedCommunitySession) consumeWindowsRelayV2BrokerStatus(
	binding windowsRelayWorkerBinding, head windowsRelayAuthorityHead, physical string) bool {
	if active == nil || !windowsRelayLaunchHex(physical, 64) {
		return false
	}
	active.brokerStatusMu.Lock()
	defer active.brokerStatusMu.Unlock()
	ready := active.brokerReady
	active.brokerReady = nil
	return ready != nil && ready.binding == binding && ready.head == head &&
		ready.physicalDigest == physical && time.Now().UnixMilli() < ready.expires
}
