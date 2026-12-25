//go:build windows

package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// Before the successor has its own F, its launch plan may only inherit the
// latest selected policy from an exactly retired, exited predecessor. This is data for
// the pinned process, never an OPEN or F permit.
func qualifyWindowsRelaySuccessorPlanScope(ctx context.Context, lease *windowsRelayHostOperationLease,
	active *windowsRelayPinnedCommunitySession, session *windowsRelayCommunityAuthoritySession,
	live func() bool, root string, owner *windows.SID, binding windowsRelayWorkerBinding,
	runtime, artifactSHA string) bool {
	if session != nil {
		session.planRouteStage.Store(40)
	}
	if ctx == nil || ctx.Err() != nil || lease == nil || active == nil || session == nil ||
		active.session != session || !active.live() || !active.plan.native || !live() ||
		active.process == nil || !active.process.live() || active.session.runtimeID != runtime ||
		active.session.binding != binding || active.plan.serverImage == "" {
		return false
	}
	session.planRouteStage.Store(41)
	control := filepath.Join(root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, owner)
	if err != nil {
		return false
	}
	session.planRouteStage.Store(42)
	schema, err := openWindowsRelayCapacitySchemaJournal(identity, owner)
	if err != nil {
		return false
	}
	if phase, _, readErr := schema.read(); readErr != nil || phase != "SCHEMA_CONFIRMED" {
		return false
	}
	session.planRouteStage.Store(43)
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, owner)
	if err != nil {
		return false
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) < 2 {
		return false
	}
	session.planRouteStage.Store(44)
	retired, command, preRestart := windowsRelaySuccessorPlanRetiredCommand(records)
	closed, closedRetired, postRestart := windowsRelaySuccessorPlanClosedCommand(records)
	if !preRestart && !postRestart {
		session.planRouteStage.Store(440)
		return false
	}
	if preRestart {
		session.planRouteStage.Store(4430)
		if !windowsRelayCapacityOldEpochExited(retired) {
			session.planRouteStage.Store(441)
			return false
		}
		if !journal.policyMatchesTracked(command, session.planRouteStage.Store) {
			session.planRouteStage.Store(442)
			return false
		}
	}
	session.planRouteStage.Store(45)
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil || (preRestart && !windowsRelayCapacityRestartEpochDifferent(retired, epoch)) ||
		(postRestart && !windowsRelayCapacityRestartEpochMatches(closed, epoch)) {
		return false
	}
	session.planRouteStage.Store(46)
	policy, err := openWindowsRelayCapacityPolicyJournal(control, owner)
	if err != nil {
		return false
	}
	defer clear(policy.key[:])
	state, revision, err := policy.storageState()
	priorRevision := uint64(0)
	if preRestart {
		priorRevision, _ = windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(command, "capacityRevision"), true)
	}
	if err != nil || state != "READY" || (preRestart && (priorRevision == 0 || revision != priorRevision)) ||
		(postRestart && revision < 1) {
		return false
	}
	session.planRouteStage.Store(47)
	selected, err := readWindowsRelayCapacitySelectedPlan(control, owner, binding.RelayID, binding.Generation)
	if err != nil {
		return false
	}
	session.planRouteStage.Store(48)
	policies, err := policy.read("policy")
	if err != nil || len(policies) != int(revision) {
		return false
	}
	p, err := windowsRelayCapacityDecodeRecord(policies[len(policies)-1])
	if err != nil || !windowsRelayCapacityPlanPolicyMatches(selected, p) ||
		(preRestart && windowsRelayCapacityRecordString(command, "policyDigest") !=
			windowsRelayCapacityRecordString(p, "policyDigest")) {
		return false
	}
	session.planRouteStage.Store(49)
	if postRestart {
		latestCommand, ok := records[len(records)-1]["command"].(map[string]any)
		if !ok || !journal.policyMatches(latestCommand) {
			return false
		}
	}
	dir, err := openWindowsRelayFloorDirectoryReadOnly(control, windowsRelayFloorControlSecurity)
	if err != nil {
		return false
	}
	floor, floorErr := dir.readHostVerifiedSnapshot(root)
	dir.close()
	view, viewErr := qualifyWindowsRelayNativeFloorSnapshot(floor)
	if floorErr != nil || viewErr != nil || view.floor.Project != binding.Project ||
		view.floor.Authority.RelayID != binding.RelayID ||
		view.floor.Authority.Generation != binding.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.Quarantined != nil ||
		view.floor.Authority.Reset != nil || view.floor.Authority.GenesisAvailable != nil {
		return false
	}
	session.planRouteStage.Store(50)
	if preRestart && view.floor.Authority.Committed.Digest != windowsRelayCapacityRecordString(command, "hostAuthorityHead") {
		// A later authenticated F transition can change authority while the
		// retired command still names its original F. The plan is only
		// process-bound data; prove the complete Host lineage before passing
		// it to the successor, which must obtain a fresh F before OPEN.
		anchors, readErr := policy.read("anchor")
		if readErr != nil || len(anchors) != int(priorRevision) {
			return false
		}
		anchor, decodeErr := windowsRelayCapacityDecodeRecord(anchors[priorRevision-1])
		if decodeErr != nil || windowsRelayCapacityVerifyAnchor(anchor, p, policy.key) != nil ||
			!windowsRelaySuccessorPlanFContinues(floor, binding, anchor,
				windowsRelayCapacityRecordString(command, "hostAuthorityHead"), view.floor.Authority.Committed.Digest) {
			return false
		}
	}
	session.planRouteStage.Store(51)
	if postRestart {
		f := windowsRelaySchemaObservation{state: "POPULATED", revision: windowsRelayCapacityRecordString(closed, "restartFRevision"),
			operation: windowsRelayCapacityRecordString(closed, "restartFOperation"), digest: windowsRelayCapacityRecordString(closed, "restartFHead")}
		if !windowsRelayCapacityOldEpochExited(closedRetired) {
			return false
		}
		old, oldOK := closed["command"].(map[string]any)
		oldRevision, revisionOK := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(old, "capacityRevision"), true)
		if !oldOK || !revisionOK || oldRevision == 0 || revision < oldRevision {
			return false
		}
		if revision <= oldRevision+1 {
			if strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) != f.revision ||
				view.floor.Authority.Committed.Operation != f.operation || view.floor.Authority.Committed.Digest != f.digest {
				return false
			}
		} else {
			if !windowsRelayCapacityLiveRefreshPollScopeLocked(lease, root, owner, binding,
				runtime, artifactSHA, active, session) {
				return false
			}
			var predecessor map[string]any
			for index := len(records) - 2; index >= 0; index-- {
				if windowsRelayCapacityRecordString(records[index], "phase") == "OPEN_CONFIRMED" {
					predecessor, _ = records[index]["command"].(map[string]any)
					break
				}
			}
			priorPolicy, priorErr := windowsRelayCapacityDecodeRecord(policies[revision-2])
			if predecessor == nil || priorErr != nil ||
				windowsRelayCapacityRecordString(predecessor, "policyDigest") !=
					windowsRelayCapacityRecordString(priorPolicy, "policyDigest") ||
				!windowsRelayCapacityLiveFDescendsPolicy(root, control, binding.Project,
					binding.RelayID, binding.Generation, policy, priorPolicy, revision-1,
					windowsRelayCapacityRecordString(predecessor, "hostAuthorityHead"),
					view.floor.Authority.Committed.Digest) {
				return false
			}
		}
		plan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
			"relayID": binding.RelayID, "relayGeneration": binding.Generation,
			"runtimeInstanceID": runtime, "sessionNonce": windowsRelayCapacityPinnedSessionNonce(runtime, session.secret)},
			"limits": selected["limits"], "operatorPlan": selected["operatorPlan"], "brokerBudgets": selected["brokerBudgets"]}
		planDigest, digestErr := windowsRelayResourcesPlanDigest(plan)
		_, path, pathOK := windowsRelayRestartResourcesIntentPath(lease.control, runtime)
		if digestErr != nil || !pathOK {
			return false
		}
		raw, readErr := windowsRelayCapacityReadProtected(path, owner, 2048)
		if readErr != nil || !windowsRelayCapacityJournalCanonical(raw) {
			return false
		}
		var intent map[string]any
		if json.Unmarshal(raw, &intent) != nil {
			return false
		}
		claimed, claimErr := windowsRelayCapacityReadProtected(path+".claimed", owner, 64)
		if claimErr != nil || !windowsRelayCapacityRecordHex(string(claimed), false) {
			return false
		}
		request := windowsRelayRestartResourcesRequest{Operation: "capacity-restart-resources", Nonce: windowsRelayCapacityRecordString(intent, "nonce"),
			RuntimeInstanceID: runtime, SessionNonce: windowsRelayCapacityPinnedSessionNonce(runtime, session.secret),
			PlanDigest: planDigest, RestartIntentDigest: windowsRelayCapacityRecordString(closed, "restartIntentDigest")}
		if !windowsRelayRestartResourcesIntentMatches(lease, owner, request, binding, active.plan.stateBinding,
			windowsRelayCapacityRecordString(closed, "recordDigest"), f, active.process.serverPID, string(claimed)) {
			return false
		}
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	session.planRouteStage.Store(52)
	return verifyWindowsRelayCapacityReadySCM(service, executable(), root, active.process.wrapperPID) &&
		active.live() && live() && ctx.Err() == nil
}

func windowsRelaySuccessorPlanFContinues(snapshot windowsRelayFloorSnapshot,
	binding windowsRelayWorkerBinding, anchor map[string]any, commandHead, currentHead string) bool {
	if commandHead == "" || currentHead == "" ||
		windowsRelayCapacityRecordString(anchor, "anchorFHead") != commandHead {
		return false
	}
	latest, err := windowsRelayCapacityProveFloorAncestor(snapshot, binding.Project,
		binding.RelayID, binding.Generation, anchor)
	return err == nil && latest.Authority.Committed.Digest == currentHead
}

func windowsRelaySuccessorPlanClosedCommand(records []map[string]any) (map[string]any, map[string]any, bool) {
	if len(records) < 3 {
		return nil, nil, false
	}
	last := windowsRelayCapacityRecordString(records[len(records)-1], "phase")
	if last != "RESTART_CLOSED" && last != "DRAIN_INTENT" && last != "DRAINED" &&
		last != "POLICY_COMMITTED" && last != "OPEN_INTENT" && last != "OPEN_CONFIRMED" {
		return nil, nil, false
	}
	for i := len(records) - 1; i >= 2; i-- {
		if windowsRelayCapacityRecordString(records[i], "phase") == "RESTART_CLOSED" &&
			windowsRelayCapacityRecordString(records[i-1], "phase") == "RESTART_F_INTENT" &&
			windowsRelayCapacityRecordString(records[i-2], "phase") == "RETIRED" {
			return records[i], records[i-2], true
		}
	}
	return nil, nil, false
}

func windowsRelaySuccessorPlanRetiredCommand(records []map[string]any) (map[string]any, map[string]any, bool) {
	if len(records) < 2 {
		return nil, nil, false
	}
	retired, intent := records[len(records)-1], records[len(records)-2]
	command, ok := retired["command"].(map[string]any)
	capacityRevision, capacityOK := windowsRelayCapacityRecordDecimal(
		windowsRelayCapacityRecordString(command, "capacityRevision"), true)
	commandRevision, commandOK := windowsRelayCapacityRecordDecimal(
		windowsRelayCapacityRecordString(command, "commandRevision"), true)
	if !ok || windowsRelayCapacityRecordString(retired, "phase") != "RETIRED" ||
		windowsRelayCapacityRecordString(intent, "phase") != "RETIRE_INTENT" ||
		!capacityOK || !commandOK || capacityRevision == 0 || capacityRevision >= windowsRelayCapacityMaxInteger/2 ||
		commandRevision != capacityRevision*2 ||
		windowsRelayCapacityRecordString(command, "desiredState") != "OPEN" ||
		windowsRelayCapacityRecordString(retired, "recordDigest") == "" {
		return nil, nil, false
	}
	return retired, command, true
}
