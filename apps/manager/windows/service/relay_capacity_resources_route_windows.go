//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

const windowsRelayResourcesOfferLifetime = 30 * time.Second

func (owner *windowsRelayResidentOwner) handleWindowsRelayNativeResources(ctx context.Context,
	session *windowsRelayCommunityAuthoritySession, raw []byte, live func() bool,
	hostOwner *windows.SID, artifactSHA string) ([]byte, error) {
	if session != nil {
		session.resourceRouteStage.Store(1)
	}
	if owner == nil || session == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil ||
		live == nil || !live() || hostOwner == nil || !hostOwner.IsValid() ||
		len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityResources
	}
	session.mu.Lock()
	issued, native, runtime, binding, secret := session.issued, session.genesis == "", session.runtimeID, session.binding, session.secret
	session.mu.Unlock()
	defer clear(secret[:])
	active := owner.communityCurrent.Load()
	if !issued || !native || secret == [32]byte{} || active == nil || active.session != session ||
		!active.plan.native || !active.live() || active.plan.binding != binding ||
		active.process == nil || !active.process.live() {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(2)
	var envelope struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, errWindowsRelayCapacityResources
	}
	if envelope.Operation == "capacity-resources-claim" {
		return owner.claimWindowsRelayNativeResources(ctx, active, raw, live, hostOwner, runtime, binding, secret)
	}
	if envelope.Operation != "capacity-resources" {
		return nil, errWindowsRelayCapacityResources
	}
	object, ok := windowsRelayResourcesVerify(raw, secret, windowsRelayResourcesRequestDomain, 6)
	if !ok || !windowsRelayCapacityExactFields(object,
		[]string{"operation", "nonce", "runtimeInstanceID", "sessionNonce", "planDigest", "mac"}) {
		return nil, errWindowsRelayCapacityResources
	}
	var request windowsRelayResourcesRequest
	if json.Unmarshal(raw, &request) != nil || request.Operation != "capacity-resources" ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.PlanDigest, false) || request.RuntimeInstanceID != runtime {
		return nil, errWindowsRelayCapacityResources
	}
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	if request.SessionNonce != hex.EncodeToString(mac.Sum(nil)) {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(3)
	current, err := owner.inspectInstalledPlan(ctx)
	// The inspector issues a new RuntimeID on every read. Compare the stable
	// installed plan here; the offer below remains bound to the pinned session.
	if err != nil || !windowsRelayCapacitySameNativePlan(active.plan, current) ||
		owner.communityCurrent.Load() != active || !active.live() {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(4)
	// The Server sends a fresh signed v2 EMPTY observation before the first
	// resource offer. Broker budgets are pinned only after this handshake.
	snapshot := session.capacitySnapshot.Load()
	if snapshot == nil || !windowsRelayResourcesCurrentV2Empty(session, snapshot) ||
		time.Since(snapshot.seenAt) < 0 || time.Since(snapshot.seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(5)
	if !windowsRelayCapacityCommandCurrentF(owner.root,
		filepath.Join(owner.root, "var", "lib", "pawtalk-manager"), binding.Project,
		map[string]any{"relayID": binding.RelayID, "relayGeneration": binding.Generation,
			"hostAuthorityHead": snapshot.f.digest}) {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(6)
	active.resourceMu.Lock()
	defer active.resourceMu.Unlock()
	if existing := active.resourceOffer; existing != nil {
		if existing.request == request && existing.f == snapshot.f && !existing.claimed && existing.target != 0 &&
			active.live() && live() && time.Since(existing.created) <= windowsRelayResourcesOfferLifetime {
			return bytes.Clone(existing.offer), nil
		}
		return nil, errWindowsRelayCapacityResources
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	defer lease.close()
	session.resourceRouteStage.Store(7)
	if owner.communityCurrent.Load() != active || !active.live() || !live() || ctx.Err() != nil ||
		session.capacitySnapshot.Load() != snapshot || time.Since(snapshot.seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacityResources
	}
	if _, _, phase, ok := readWindowsRelayCapacitySchemaScope(owner.root, hostOwner,
		binding, runtime, artifactSHA); !ok || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(8)
	selected, err := readWindowsRelayCapacitySelectedPlan(lease.control, hostOwner,
		binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	fullPlan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"runtimeInstanceID": runtime, "sessionNonce": request.SessionNonce},
		"limits": selected["limits"], "operatorPlan": selected["operatorPlan"],
		"brokerBudgets": selected["brokerBudgets"]}
	digest, err := windowsRelayResourcesPlanDigest(fullPlan)
	if err != nil || digest != request.PlanDigest {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(9)
	policy, err := openWindowsRelayCapacityPolicyJournal(lease.control, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	defer clear(policy.key[:])
	state, revision, err := policy.storageState()
	if err != nil || state != "EMPTY" || revision != 0 {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(10)
	commandRoot, valid := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityCommandRoot)
	if !valid {
		return nil, errWindowsRelayCapacityResources
	}
	if _, statErr := os.Lstat(commandRoot); statErr == nil {
		identity, err := openWindowsRelayCapacityHostIdentity(lease.control, binding.Project, hostOwner)
		if err != nil {
			return nil, errWindowsRelayCapacityResources
		}
		commands, err := openWindowsRelayCapacityCommandJournal(lease.control, identity, hostOwner)
		if err != nil {
			return nil, errWindowsRelayCapacityResources
		}
		defer clear(commands.key[:])
		records, err := commands.readLocked()
		if err != nil || len(records) != 0 {
			return nil, errWindowsRelayCapacityResources
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, errWindowsRelayCapacityResources
	}
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	floor, floorErr := dir.readHostVerifiedSnapshot(owner.root)
	dir.close()
	view, viewErr := qualifyWindowsRelayNativeFloorSnapshot(floor)
	if floorErr != nil || viewErr != nil || view.floor.Project != binding.Project ||
		view.floor.Authority.RelayID != binding.RelayID ||
		view.floor.Authority.Generation != binding.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.Quarantined != nil ||
		view.floor.Authority.GenesisAvailable != nil || view.floor.Authority.Reset != nil ||
		strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) != snapshot.f.revision ||
		view.floor.Authority.Committed.Operation != snapshot.f.operation ||
		view.floor.Authority.Committed.Digest != snapshot.f.digest {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(11)
	target, err := pinWindowsRelayResourceTarget(active)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	pid, err := windows.GetProcessId(target)
	_ = windows.CloseHandle(target)
	if err != nil || pid == 0 {
		return nil, errWindowsRelayCapacityResources
	}
	// Persist a one-use intent before creating or duplicating any scoped
	// capability. A crash after this point requires controlled process recovery.
	if err := writeWindowsRelayResourcesIntent(lease, hostOwner, request, binding,
		active.plan.stateBinding, snapshot.f, pid); err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(12)
	offer, err := provisionWindowsRelayScopedResources(active, selected)
	if err != nil || offer == nil {
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(13)
	offer.request, offer.created, offer.f = request, time.Now(), snapshot.f
	sources := [4]windows.Handle{offer.payload, offer.checkpoint.broker,
		offer.checkpoint.peer, offer.checkpoint.stage}
	for index, source := range sources {
		if err := windows.DuplicateHandle(windows.CurrentProcess(), source, offer.target,
			&offer.remote[index], 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil ||
			!active.live() || !live() || ctx.Err() != nil {
			offer.closeUnclaimedRemote()
			offer.closeLocal()
			return nil, errWindowsRelayCapacityResources
		}
	}
	session.resourceRouteStage.Store(14)
	values := windowsRelayResourcesHandles{Payload: strconv.FormatUint(uint64(offer.remote[0]), 10),
		Broker:          strconv.FormatUint(uint64(offer.remote[1]), 10),
		CheckpointPipe:  strconv.FormatUint(uint64(offer.remote[2]), 10),
		CheckpointStage: strconv.FormatUint(uint64(offer.remote[3]), 10)}
	frame := windowsRelayResourcesOfferFrame{Operation: "capacity-resources-result",
		Nonce: request.Nonce, RuntimeInstanceID: runtime, SessionNonce: request.SessionNonce,
		PlanDigest: request.PlanDigest, RelayID: binding.RelayID, RelayGeneration: binding.Generation,
		StateBinding: active.plan.stateBinding, Handles: values}
	offer.offer, err = windowsRelayResourcesSign(frame, secret, windowsRelayResourcesResponseDomain)
	if err != nil || len(offer.offer) > windowsRelayFrameLimit {
		offer.closeUnclaimedRemote()
		offer.closeLocal()
		return nil, errWindowsRelayCapacityResources
	}
	session.resourceRouteStage.Store(0)
	offer.offerDigest = windowsRelayCapacityRecordDigest(windowsRelayResourcesOfferDomain, offer.offer)
	active.resourceOffer = offer
	// The process handle belongs to this offer. Unclaimed handles are revoked
	// after a bounded wait; claimed handles remain until exact process exit.
	go owner.watchWindowsRelayResourceOffer(active, offer)
	return bytes.Clone(offer.offer), nil
}

func (owner *windowsRelayResidentOwner) claimWindowsRelayNativeResources(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool,
	hostOwner *windows.SID, runtime string, binding windowsRelayWorkerBinding,
	secret [32]byte) ([]byte, error) {
	active.session.resourceRouteStage.Store(21)
	object, ok := windowsRelayResourcesVerify(raw, secret, windowsRelayResourcesClaimDomain, 7)
	if !ok || !windowsRelayCapacityExactFields(object,
		[]string{"operation", "nonce", "runtimeInstanceID", "sessionNonce", "planDigest", "offerDigest", "mac"}) {
		return nil, errWindowsRelayCapacityResources
	}
	var claim windowsRelayResourcesClaim
	if json.Unmarshal(raw, &claim) != nil || claim.Operation != "capacity-resources-claim" ||
		claim.RuntimeInstanceID != runtime || !windowsRelayCapacityRecordHex(claim.OfferDigest, false) {
		return nil, errWindowsRelayCapacityResources
	}
	active.resourceMu.Lock()
	defer active.resourceMu.Unlock()
	offer := active.resourceOffer
	if offer == nil || offer.target == 0 || !active.live() || !live() || ctx.Err() != nil ||
		(!offer.claimed && time.Since(offer.created) > windowsRelayResourcesOfferLifetime) ||
		claim.Nonce != offer.request.Nonce || claim.SessionNonce != offer.request.SessionNonce ||
		claim.PlanDigest != offer.request.PlanDigest || claim.OfferDigest != offer.offerDigest ||
		!windowsRelayProcessAlive(offer.target) || !windowsRelayProcessInJob(offer.target, active.process.job) ||
		!windowsRelayMatchesImage(offer.target, active.plan.serverImage) ||
		!windowsRelayCommunityServiceIdentity(offer.target, active.process.service) {
		return nil, errWindowsRelayCapacityResources
	}
	active.session.resourceRouteStage.Store(22)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	defer lease.close()
	active.session.resourceRouteStage.Store(23)
	snapshot := active.session.capacitySnapshot.Load()
	if owner.communityCurrent.Load() != active || !active.live() || !live() || snapshot == nil ||
		snapshot.f != offer.f || !windowsRelayResourcesCurrentV2Empty(active.session, snapshot) ||
		time.Since(snapshot.seenAt) < 0 ||
		time.Since(snapshot.seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacityResources
	}
	active.session.resourceRouteStage.Store(24)
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	floor, floorErr := dir.readHostVerifiedSnapshot(owner.root)
	dir.close()
	view, viewErr := qualifyWindowsRelayNativeFloorSnapshot(floor)
	if floorErr != nil || viewErr != nil || view.floor.Project != binding.Project ||
		view.floor.Authority.RelayID != binding.RelayID || view.floor.Authority.Generation != binding.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.Quarantined != nil ||
		view.floor.Authority.GenesisAvailable != nil || view.floor.Authority.Reset != nil ||
		strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) != snapshot.f.revision ||
		view.floor.Authority.Committed.Operation != snapshot.f.operation ||
		view.floor.Authority.Committed.Digest != snapshot.f.digest {
		return nil, errWindowsRelayCapacityResources
	}
	active.session.resourceRouteStage.Store(25)
	selected, err := readWindowsRelayCapacitySelectedPlan(lease.control, hostOwner, binding.RelayID, binding.Generation)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	plan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": binding.RelayID, "relayGeneration": binding.Generation,
		"runtimeInstanceID": runtime, "sessionNonce": claim.SessionNonce},
		"limits": selected["limits"], "operatorPlan": selected["operatorPlan"],
		"brokerBudgets": selected["brokerBudgets"]}
	planDigest, err := windowsRelayResourcesPlanDigest(plan)
	if err != nil || planDigest != claim.PlanDigest {
		return nil, errWindowsRelayCapacityResources
	}
	active.session.resourceRouteStage.Store(26)
	if !offer.claimed {
		policy, err := openWindowsRelayCapacityPolicyJournal(lease.control, hostOwner)
		if err != nil {
			return nil, errWindowsRelayCapacityResources
		}
		state, revision, stateErr := policy.storageState()
		clear(policy.key[:])
		if stateErr != nil || state != "EMPTY" || revision != 0 {
			return nil, errWindowsRelayCapacityResources
		}
	}
	if err := windowsRelayResourcesFinalizeClaim(offer,
		func() error { return writeWindowsRelayResourcesClaim(lease, hostOwner, runtime, offer.offerDigest) },
		windows.CloseHandle); err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	active.session.resourceRouteStage.Store(27)
	response := claim
	response.Operation = "capacity-resources-confirmed"
	response.MAC = ""
	result, err := windowsRelayResourcesSign(response, secret, windowsRelayResourcesConfirmedDomain)
	if err == nil {
		active.session.resourceRouteStage.Store(0)
	}
	return result, err
}

// Persist before consuming the Host's local pipe peer. A transient storage
// failure leaves the exact claim retryable with the same offer and handles.
func windowsRelayResourcesFinalizeClaim(offer *windowsRelayScopedResourceOffer,
	persist func() error, closePeer func(windows.Handle) error) error {
	if offer == nil || persist == nil || closePeer == nil || offer.checkpoint == nil {
		return errWindowsRelayCapacityResources
	}
	if err := persist(); err != nil {
		return errWindowsRelayCapacityResources
	}
	if !offer.claimed {
		if offer.checkpoint.peer == 0 || closePeer(offer.checkpoint.peer) != nil {
			return errWindowsRelayCapacityResources
		}
		offer.checkpoint.peer = 0
		offer.claimed = true
	}
	return nil
}

func (owner *windowsRelayResidentOwner) watchWindowsRelayResourceOffer(
	active *windowsRelayPinnedCommunitySession, offer *windowsRelayScopedResourceOffer) {
	timer := time.NewTimer(windowsRelayResourcesOfferLifetime)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-owner.life.Done():
	}
	active.resourceMu.Lock()
	if !offer.claimed {
		offer.closeUnclaimedRemote()
		offer.closeLocal()
		active.resourceMu.Unlock()
		return
	}
	active.resourceMu.Unlock()
	// Once claimed, the Server may already be using the scoped handles. Never
	// close target handles because of a lost Host reply or session disconnect.
	_, _ = windows.WaitForSingleObject(offer.target, windows.INFINITE)
	active.resourceMu.Lock()
	offer.closeLocal()
	active.resourceMu.Unlock()
}
