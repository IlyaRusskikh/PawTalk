//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsRelayRestartResourcesRequestDomain = "pawtalk/relay-capacity/windows-restart-resources-request/v1"
const windowsRelayRestartResourcesResponseDomain = "pawtalk/relay-capacity/windows-restart-resources-response/v1"
const windowsRelayRestartResourcesClaimDomain = "pawtalk/relay-capacity/windows-restart-resources-claim/v1"
const windowsRelayRestartResourcesConfirmedDomain = "pawtalk/relay-capacity/windows-restart-resources-confirmed/v1"
const windowsRelayRestartResourcesOfferDomain = "pawtalk/relay-capacity/windows-restart-resources-offer/v1"

type windowsRelayRestartResourcesClaim struct {
	windowsRelayRestartResourcesRequest
	OfferDigest string `json:"offerDigest"`
}

// Every invocation rechecks C, F, the selected P, the old process and SCM.
// The signed Server observation is consumed exactly once before the Host lock.
func (owner *windowsRelayResidentOwner) qualifyWindowsRelayRestartResources(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, observed *windowsRelayRestartObservation,
	request windowsRelayRestartResourcesRequest, live func() bool, hostOwner *windows.SID,
	lease *windowsRelayHostOperationLease) (map[string]any, string, bool) {
	if owner == nil || active == nil || observed == nil || lease == nil ||
		owner.communityCurrent.Load() != active || !active.live() || !live() || ctx.Err() != nil ||
		!observed.current(active) || observed.snapshot.f.state != "POPULATED" {
		return nil, "", false
	}
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, observed.binding.Project, hostOwner)
	if err != nil {
		return nil, "", false
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, hostOwner)
	if err != nil {
		return nil, "", false
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) < 3 {
		return nil, "", false
	}
	last, retired := records[len(records)-1], records[len(records)-3]
	command, commandOK := last["command"].(map[string]any)
	if !commandOK || windowsRelayCapacityRecordString(last, "phase") != "RESTART_CLOSED" ||
		windowsRelayCapacityRecordString(retired, "phase") != "RETIRED" ||
		!windowsRelayCapacityOldEpochExited(retired) ||
		windowsRelayCapacityRecordString(last, "restartIntentDigest") != request.RestartIntentDigest ||
		windowsRelayCapacityRecordString(last, "restartRuntimeInstanceID") != observed.runtime ||
		windowsRelayCapacityRecordString(last, "restartSessionNonce") != observed.sessionNonce ||
		windowsRelayCapacityRecordString(last, "restartFRevision") != observed.snapshot.f.revision ||
		windowsRelayCapacityRecordString(last, "restartFOperation") != observed.snapshot.f.operation ||
		windowsRelayCapacityRecordString(last, "restartFHead") != observed.snapshot.f.digest ||
		windowsRelayCapacityRecordString(last, "observedServerRevision") != observed.snapshot.cRevision ||
		windowsRelayCapacityRecordString(last, "observedServerDigest") != observed.snapshot.cDigest ||
		windowsRelayCapacityRecordString(last, "restartServerSDigest") != observed.sDigest ||
		windowsRelayCapacityRecordString(last, "restartBrokerBudgetDigest") != observed.budgetDigest ||
		!observed.snapshot.matchesStoredCommand(command, observed.snapshot.cRevision, observed.snapshot.cDigest) ||
		!journal.policyMatches(command) {
		return nil, "", false
	}
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil || !windowsRelayCapacityRestartEpochMatches(last, epoch) ||
		!windowsRelayCapacityRestartEpochDifferent(retired, epoch) {
		return nil, "", false
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, hostOwner)
	if err != nil {
		return nil, "", false
	}
	defer clear(policy.key[:])
	state, revision, err := policy.storageState()
	if err != nil || state != "READY" || revision == 0 {
		return nil, "", false
	}
	selected, err := readWindowsRelayCapacitySelectedPlan(control, hostOwner,
		observed.binding.RelayID, observed.binding.Generation)
	if err != nil {
		return nil, "", false
	}
	operatorPlan, ok := selected["operatorPlan"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(operatorPlan, "brokerBudgetDigest") != observed.budgetDigest {
		return nil, "", false
	}
	policies, err := policy.read("policy")
	if err != nil || len(policies) != int(revision) {
		return nil, "", false
	}
	currentPolicy, err := windowsRelayCapacityDecodeRecord(policies[len(policies)-1])
	if err != nil {
		return nil, "", false
	}
	heads, err := policy.read("head")
	if err != nil || len(heads) != int(revision) {
		return nil, "", false
	}
	head, err := windowsRelayCapacityDecodeRecord(heads[len(heads)-1])
	if err != nil {
		return nil, "", false
	}
	projection, err := windowsRelayCapacityProjection(currentPolicy, head, policy.key)
	if err != nil || !windowsRelayCapacityMatchesProjection(observed.snapshot.s, projection) {
		return nil, "", false
	}
	fullPlan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": observed.binding.RelayID, "relayGeneration": observed.binding.Generation,
		"runtimeInstanceID": observed.runtime, "sessionNonce": observed.sessionNonce},
		"limits": selected["limits"], "operatorPlan": selected["operatorPlan"],
		"brokerBudgets": selected["brokerBudgets"]}
	planDigest, err := windowsRelayResourcesPlanDigest(fullPlan)
	if err != nil || planDigest != request.PlanDigest {
		return nil, "", false
	}
	dir, err := openWindowsRelayFloorDirectoryReadOnly(control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, "", false
	}
	floor, floorErr := dir.readHostVerifiedSnapshot(owner.root)
	dir.close()
	view, viewErr := qualifyWindowsRelayNativeFloorSnapshot(floor)
	if floorErr != nil || viewErr != nil || view.floor.Project != observed.binding.Project ||
		view.floor.Authority.RelayID != observed.binding.RelayID ||
		view.floor.Authority.Generation != observed.binding.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil ||
		strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) != observed.snapshot.f.revision ||
		view.floor.Authority.Committed.Operation != observed.snapshot.f.operation ||
		view.floor.Authority.Committed.Digest != observed.snapshot.f.digest {
		return nil, "", false
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, "", false
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", owner.root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil, "", false
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	if !verifyWindowsRelayCapacityReadySCM(service, executable(), owner.root, active.process.wrapperPID) ||
		!observed.current(active) || !windowsRelayCapacityOldEpochExited(retired) {
		return nil, "", false
	}
	return selected, windowsRelayCapacityRecordString(last, "recordDigest"), true
}

func (owner *windowsRelayResidentOwner) handleWindowsRelayNativeRestartResources(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool,
	hostOwner *windows.SID) ([]byte, error) {
	if owner == nil || active == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil ||
		live == nil || !live() || hostOwner == nil || !hostOwner.IsValid() ||
		len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityResources
	}
	session := active.session
	if session == nil || !active.plan.native || !active.live() ||
		active.process == nil || !active.process.live() || owner.communityCurrent.Load() != active {
		return nil, errWindowsRelayCapacityResources
	}
	session.mu.Lock()
	observationNonce := session.capacityObservedNonce
	secret, runtime := session.secret, session.runtimeID
	session.mu.Unlock()
	defer clear(secret[:])
	var envelope struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return nil, errWindowsRelayCapacityResources
	}
	isClaim := envelope.Operation == "capacity-restart-resources-claim"
	if !isClaim && envelope.Operation != "capacity-restart-resources" {
		return nil, errWindowsRelayCapacityResources
	}
	domain, fields := windowsRelayRestartResourcesRequestDomain, 7
	if isClaim {
		domain, fields = windowsRelayRestartResourcesClaimDomain, 8
	}
	object, ok := windowsRelayResourcesVerify(raw, secret, domain, fields)
	if !ok {
		return nil, errWindowsRelayCapacityResources
	}
	want := []string{"operation", "nonce", "runtimeInstanceID", "sessionNonce",
		"restartIntentDigest", "planDigest", "mac"}
	if isClaim {
		want = append(want, "offerDigest")
	}
	if !windowsRelayCapacityExactFields(object, want) {
		return nil, errWindowsRelayCapacityResources
	}
	var request windowsRelayRestartResourcesRequest
	if json.Unmarshal(raw, &request) != nil || request.RuntimeInstanceID != runtime ||
		!windowsRelayCapacityRecordHex(request.Nonce, false) ||
		!windowsRelayCapacityRecordHex(request.RestartIntentDigest, false) ||
		!windowsRelayCapacityRecordHex(request.PlanDigest, false) ||
		request.SessionNonce != windowsRelayCapacityPinnedSessionNonce(runtime, secret) {
		return nil, errWindowsRelayCapacityResources
	}
	var claim windowsRelayRestartResourcesClaim
	if isClaim {
		if json.Unmarshal(raw, &claim) != nil || !windowsRelayCapacityRecordHex(claim.OfferDigest, false) {
			return nil, errWindowsRelayCapacityResources
		}
	}
	observed, err := windowsRelayRestartReadObservation(active, observationNonce)
	if err != nil || observed.runtime != runtime || observed.sessionNonce != request.SessionNonce {
		return nil, errWindowsRelayCapacityResources
	}
	defer clear(observed.secret[:])
	active.resourceMu.Lock()
	defer active.resourceMu.Unlock()
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	defer lease.close()
	selected, closedDigest, ok := owner.qualifyWindowsRelayRestartResources(ctx, active, observed,
		request, live, hostOwner, lease)
	if !ok {
		return nil, errWindowsRelayCapacityResources
	}
	if isClaim {
		return owner.claimWindowsRelayRestartResources(ctx, active, observed, request, claim,
			closedDigest, live, hostOwner, lease)
	}
	if existing := active.resourceOffer; existing != nil {
		if existing.restartIntentDigest == request.RestartIntentDigest &&
			existing.request.Nonce == request.Nonce && existing.request.PlanDigest == request.PlanDigest &&
			existing.offer != nil && !existing.claimed && existing.target != 0 &&
			time.Since(existing.created) <= windowsRelayResourcesOfferLifetime {
			return bytes.Clone(existing.offer), nil
		}
		return nil, errWindowsRelayCapacityResources
	}
	target, err := pinWindowsRelayResourceTarget(active)
	if err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	pid, err := windows.GetProcessId(target)
	_ = windows.CloseHandle(target)
	if err != nil || pid == 0 || !observed.current(active) {
		return nil, errWindowsRelayCapacityResources
	}
	if err := writeWindowsRelayRestartResourcesIntent(lease, hostOwner, request, observed.binding,
		active.plan.stateBinding, closedDigest, observed.snapshot.f, pid); err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	offer, err := provisionWindowsRelayScopedResources(active, selected)
	if err != nil || offer == nil {
		return nil, errWindowsRelayCapacityResources
	}
	offer.request = windowsRelayResourcesRequest{Operation: request.Operation, Nonce: request.Nonce,
		RuntimeInstanceID: request.RuntimeInstanceID, SessionNonce: request.SessionNonce,
		PlanDigest: request.PlanDigest}
	offer.restartIntentDigest, offer.f, offer.created = request.RestartIntentDigest, observed.snapshot.f, time.Now()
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
	handles := map[string]any{"payload": strconv.FormatUint(uint64(offer.remote[0]), 10),
		"broker":          strconv.FormatUint(uint64(offer.remote[1]), 10),
		"checkpointPipe":  strconv.FormatUint(uint64(offer.remote[2]), 10),
		"checkpointStage": strconv.FormatUint(uint64(offer.remote[3]), 10)}
	response := map[string]any{"operation": "capacity-restart-resources-result",
		"nonce": request.Nonce, "runtimeInstanceID": runtime, "sessionNonce": request.SessionNonce,
		"restartIntentDigest": request.RestartIntentDigest, "planDigest": request.PlanDigest,
		"relayID": observed.binding.RelayID, "relayGeneration": observed.binding.Generation,
		"stateBinding": active.plan.stateBinding, "handles": handles}
	offer.offer, err = windowsRelayResourcesSign(response, secret, windowsRelayRestartResourcesResponseDomain)
	if err != nil || len(offer.offer) > windowsRelayFrameLimit {
		offer.closeUnclaimedRemote()
		offer.closeLocal()
		return nil, errWindowsRelayCapacityResources
	}
	offer.offerDigest = windowsRelayCapacityRecordDigest(windowsRelayRestartResourcesOfferDomain, offer.offer)
	active.resourceOffer = offer
	go owner.watchWindowsRelayResourceOffer(active, offer)
	return bytes.Clone(offer.offer), nil
}

func (owner *windowsRelayResidentOwner) claimWindowsRelayRestartResources(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, observed *windowsRelayRestartObservation,
	request windowsRelayRestartResourcesRequest, claim windowsRelayRestartResourcesClaim,
	closedDigest string, live func() bool, hostOwner *windows.SID,
	lease *windowsRelayHostOperationLease) ([]byte, error) {
	offer := active.resourceOffer
	if offer == nil || offer.target == 0 || offer.restartIntentDigest != request.RestartIntentDigest ||
		offer.request.Nonce != request.Nonce || offer.request.PlanDigest != request.PlanDigest ||
		offer.offerDigest != claim.OfferDigest || offer.f != observed.snapshot.f ||
		(!offer.claimed && time.Since(offer.created) > windowsRelayResourcesOfferLifetime) ||
		!windowsRelayProcessAlive(offer.target) || !windowsRelayProcessInJob(offer.target, active.process.job) ||
		!windowsRelayMatchesImage(offer.target, active.plan.serverImage) ||
		!windowsRelayCommunityServiceIdentity(offer.target, active.process.service) ||
		!observed.current(active) || !live() || ctx.Err() != nil {
		return nil, errWindowsRelayCapacityResources
	}
	pid, err := windows.GetProcessId(offer.target)
	if err != nil || !windowsRelayRestartResourcesIntentMatches(lease, hostOwner, request,
		observed.binding, active.plan.stateBinding, closedDigest, observed.snapshot.f, pid, "") {
		return nil, errWindowsRelayCapacityResources
	}
	if err := windowsRelayResourcesFinalizeClaim(offer,
		func() error {
			return writeWindowsRelayRestartResourcesClaim(lease, hostOwner,
				request.RuntimeInstanceID, offer.offerDigest)
		}, windows.CloseHandle); err != nil {
		return nil, errWindowsRelayCapacityResources
	}
	if !windowsRelayRestartResourcesIntentMatches(lease, hostOwner, request,
		observed.binding, active.plan.stateBinding, closedDigest, observed.snapshot.f, pid, offer.offerDigest) {
		return nil, errWindowsRelayCapacityResources
	}
	response := map[string]any{"operation": "capacity-restart-resources-confirmed",
		"nonce": request.Nonce, "runtimeInstanceID": request.RuntimeInstanceID,
		"sessionNonce": request.SessionNonce, "restartIntentDigest": request.RestartIntentDigest,
		"planDigest": request.PlanDigest, "offerDigest": offer.offerDigest}
	return windowsRelayResourcesSign(response, observed.secret, windowsRelayRestartResourcesConfirmedDomain)
}
