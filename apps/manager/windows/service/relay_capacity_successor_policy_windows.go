//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

var errWindowsRelayCapacitySuccessorPolicy = errors.New("Windows Relay successor policy is unavailable")

type windowsRelayCapacitySuccessorCommand struct {
	Action     string `json:"action"`
	Project    string `json:"project"`
	RelayID    string `json:"relayId"`
	Generation string `json:"generation"`
	Mode       string `json:"mode,omitempty"`
}

func parseWindowsRelayCapacitySuccessorCommand(raw, action string) (windowsRelayCapacitySuccessorCommand, bool) {
	var command windowsRelayCapacitySuccessorCommand
	if len(raw) == 0 || len(raw) > windowsRelayOperatorCommandLimit ||
		rejectDuplicateJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &command) != nil ||
		command.Action != action || (command.Mode != "" && command.Mode != "live-authority") ||
		!windowsRelayFloorProject.MatchString(command.Project) ||
		!windowsRelayLaunchHex(command.RelayID, 64) || !windowsRelayLaunchHex(command.Generation, 64) {
		return windowsRelayCapacitySuccessorCommand{}, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && string(canonical) == raw
}

// Kept for the initial P1 successor contract. Later revisions use the generic
// next-policy calculation and retain the same operator-selected limits.
func windowsRelayCapacitySuccessorPolicyDigest(identity windowsRelayCapacityIdentityRecord,
	policy *windowsRelayCapacityPolicyJournal, p1 map[string]any,
	fHead, operation string) (string, error) {
	return windowsRelayCapacityNextPolicyDigest(identity, policy, p1, 1, fHead, operation)
}

// Compute the exact next P digest before publishing a DRAIN command. The
// predecessor and its authenticated head must already be the current durable
// policy; this keeps retries bound to one proposed policy even when F advances.
func windowsRelayCapacityNextPolicyDigest(identity windowsRelayCapacityIdentityRecord,
	policy *windowsRelayCapacityPolicyJournal, previous map[string]any,
	previousRevision uint64, fHead, operation string) (string, error) {
	if policy == nil || previous == nil || previousRevision == 0 ||
		windowsRelayCapacityRecordString(previous, "capacityRevision") != strconv.FormatUint(previousRevision, 10) {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	policies, err := policy.read("policy")
	if err != nil || len(policies) < int(previousRevision) || len(policies) > int(previousRevision)+1 {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	stored, err := windowsRelayCapacityDecodeRecord(policies[previousRevision-1])
	if err != nil || windowsRelayCapacityVerifyPolicy(stored, policy.key) != nil {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	proposedPrevious, marshalErr := json.Marshal(previous)
	storedPrevious, storedErr := json.Marshal(stored)
	if marshalErr != nil || storedErr != nil || !bytes.Equal(proposedPrevious, storedPrevious) {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	heads, err := policy.read("head")
	if err != nil || len(heads) < int(previousRevision) || len(heads) > int(previousRevision)+1 {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	priorHead, err := windowsRelayCapacityDecodeRecord(heads[previousRevision-1])
	if err != nil {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	domain, ok := windowsRelayCapacityRecordDomain("head", windowsRelayCapacityRecordString(priorHead, "schemaVersion"))
	if !ok {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	payload, err := windowsRelayCapacityRecordPayload(priorHead, "headMAC")
	if err != nil {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	limits, limitsOK := previous["limits"].(map[string]any)
	operatorPlan, planOK := previous["operatorPlan"].(map[string]any)
	if !limitsOK || !planOK {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	proposed, err := windowsRelayCapacityMakePolicy(identity,
		windowsRelayCapacityRecordString(previous, "relayID"),
		windowsRelayCapacityRecordString(previous, "relayGeneration"), fHead,
		strconv.FormatUint(previousRevision+1, 10),
		windowsRelayCapacityRecordDigest(domain, payload), operation, limits, operatorPlan, policy.key)
	if err != nil {
		return "", errWindowsRelayCapacitySuccessorPolicy
	}
	return windowsRelayCapacityRecordString(proposed, "policyDigest"), nil
}

// The signed successor observation still carries predecessor S/C. RESTART_CLOSED
// proves the new exact process and F; it does not itself authorize a new P.
func windowsRelayCapacitySuccessorPredecessor(records []map[string]any,
	proof windowsRelayFreshPopulatedObservation, epoch map[string]string,
	policy *windowsRelayCapacityPolicyJournal, selected map[string]any) (map[string]any, map[string]any, uint64, bool) {
	if len(records) < 9 || proof.active == nil || proof.active.session == nil ||
		proof.snapshot == nil || policy == nil || selected == nil {
		return nil, nil, 0, false
	}
	var closed map[string]any
	for i := len(records) - 1; i >= 0; i-- {
		if windowsRelayCapacityRecordString(records[i], "phase") == "RESTART_CLOSED" {
			if i < 3 || windowsRelayCapacityRecordString(records[i-1], "phase") != "RESTART_F_INTENT" ||
				windowsRelayCapacityRecordString(records[i-2], "phase") != "RETIRED" ||
				windowsRelayCapacityRecordString(records[i-3], "phase") != "RETIRE_INTENT" ||
				!windowsRelayCapacityOldEpochExited(records[i-2]) {
				return nil, nil, 0, false
			}
			closed = records[i]
			break
		}
	}
	if closed == nil || !windowsRelayCapacityRestartEpochMatches(closed, epoch) ||
		windowsRelayCapacityRecordString(closed, "restartRuntimeInstanceID") != proof.active.session.runtimeID ||
		windowsRelayCapacityRecordString(closed, "restartFRevision") != proof.snapshot.f.revision ||
		windowsRelayCapacityRecordString(closed, "restartFOperation") != proof.snapshot.f.operation ||
		windowsRelayCapacityRecordString(closed, "restartFHead") != proof.snapshot.f.digest ||
		windowsRelayCapacityRecordString(closed, "observedServerRevision") != proof.snapshot.cRevision ||
		windowsRelayCapacityRecordString(closed, "observedServerDigest") != proof.snapshot.cDigest {
		return nil, nil, 0, false
	}
	serverS, err := json.Marshal(proof.snapshot.s)
	if err != nil || windowsRelayCapacityRecordString(closed, "restartServerSDigest") !=
		windowsRelayCapacityRecordDigest(windowsRelayRestartServerSDomain, serverS) {
		return nil, nil, 0, false
	}
	old, ok := closed["command"].(map[string]any)
	priorRevision, revisionOK := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(old, "capacityRevision"), true)
	commandRevision, commandOK := windowsRelayCapacityRecordDecimal(windowsRelayCapacityRecordString(old, "commandRevision"), true)
	if !ok || !revisionOK || !commandOK || priorRevision == 0 || priorRevision >= windowsRelayCapacityMaxInteger/2 ||
		commandRevision != priorRevision*2 || windowsRelayCapacityRecordString(old, "desiredState") != "OPEN" ||
		!proof.snapshot.matchesStoredCommand(old, proof.snapshot.cRevision, proof.snapshot.cDigest) {
		return nil, nil, 0, false
	}
	policies, err := policy.read("policy")
	if err != nil || len(policies) < int(priorRevision) || len(policies) > int(priorRevision)+1 {
		return nil, nil, 0, false
	}
	previous, err := windowsRelayCapacityDecodeRecord(policies[priorRevision-1])
	if err != nil || windowsRelayCapacityVerifyPolicy(previous, policy.key) != nil ||
		windowsRelayCapacityRecordString(previous, "policyDigest") !=
			windowsRelayCapacityRecordString(old, "policyDigest") {
		return nil, nil, 0, false
	}
	heads, err := policy.read("head")
	if err != nil || len(heads) < int(priorRevision) || len(heads) > int(priorRevision)+1 {
		return nil, nil, 0, false
	}
	head, err := windowsRelayCapacityDecodeRecord(heads[priorRevision-1])
	if err != nil {
		return nil, nil, 0, false
	}
	projection, err := windowsRelayCapacityProjection(previous, head, policy.key)
	if err != nil || !windowsRelayCapacityMatchesProjection(proof.snapshot.s, projection) {
		return nil, nil, 0, false
	}
	for _, key := range []string{"limits", "operatorPlan"} {
		prior, a := json.Marshal(previous[key])
		chosen, b := json.Marshal(selected[key])
		if a != nil || b != nil || !bytes.Equal(prior, chosen) {
			return nil, nil, 0, false
		}
	}
	return closed, previous, priorRevision, true
}

func windowsRelayCapacitySuccessorResourcesClaimed(lease *windowsRelayHostOperationLease,
	owner *windows.SID, active *windowsRelayPinnedCommunitySession, closed map[string]any,
	proof windowsRelayFreshPopulatedObservation, selected map[string]any, sessionNonce string) bool {
	if lease == nil || owner == nil || active == nil || active.process == nil ||
		active.process.serverPID == 0 || closed == nil || proof.snapshot == nil || selected == nil {
		return false
	}
	runtime := active.session.runtimeID
	plan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": active.plan.binding.RelayID, "relayGeneration": active.plan.binding.Generation,
		"runtimeInstanceID": runtime, "sessionNonce": sessionNonce},
		"limits": selected["limits"], "operatorPlan": selected["operatorPlan"],
		"brokerBudgets": selected["brokerBudgets"]}
	planDigest, err := windowsRelayResourcesPlanDigest(plan)
	if err != nil {
		return false
	}
	_, path, ok := windowsRelayRestartResourcesIntentPath(lease.control, runtime)
	if !ok {
		return false
	}
	raw, err := windowsRelayCapacityReadProtected(path, owner, 2048)
	if err != nil || !windowsRelayCapacityJournalCanonical(raw) {
		return false
	}
	var intent map[string]any
	if json.Unmarshal(raw, &intent) != nil {
		return false
	}
	claimed, err := windowsRelayCapacityReadProtected(path+".claimed", owner, 64)
	if err != nil || !windowsRelayCapacityRecordHex(string(claimed), false) {
		return false
	}
	request := windowsRelayRestartResourcesRequest{
		Operation: "capacity-restart-resources", Nonce: windowsRelayCapacityRecordString(intent, "nonce"),
		RuntimeInstanceID: runtime, SessionNonce: sessionNonce, PlanDigest: planDigest,
		RestartIntentDigest: windowsRelayCapacityRecordString(closed, "restartIntentDigest")}
	return windowsRelayRestartResourcesIntentMatches(lease, owner, request, active.plan.binding,
		active.plan.stateBinding, windowsRelayCapacityRecordString(closed, "recordDigest"),
		proof.snapshot.f, active.process.serverPID, string(claimed))
}

func windowsRelayCapacitySuccessorCurrentF(root, control, project, relayID, generation string,
	f windowsRelaySchemaObservation) bool {
	dir, err := openWindowsRelayFloorDirectoryReadOnly(control, windowsRelayFloorControlSecurity)
	if err != nil {
		return false
	}
	defer dir.close()
	snapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil {
		return false
	}
	view, err := qualifyWindowsRelayNativeFloorSnapshot(snapshot)
	return err == nil && view.floor.Project == project &&
		view.floor.Authority.RelayID == relayID && view.floor.Authority.Generation == generation &&
		view.floor.Authority.Pending == nil && view.floor.Authority.GenesisAvailable == nil &&
		view.floor.Authority.Quarantined == nil && view.floor.Authority.Reset == nil &&
		strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) == f.revision &&
		view.floor.Authority.Committed.Operation == f.operation &&
		view.floor.Authority.Committed.Digest == f.digest
}

func windowsRelayCapacitySuccessorReadySCM(owner *windowsRelayResidentOwner,
	active *windowsRelayPinnedCommunitySession) bool {
	if owner == nil || active == nil || active.process == nil || !active.live() {
		return false
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name := serviceName("server", owner.root)
	handle, err := windows.OpenService(scm, wide(name), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	service := &mgr.Service{Name: name, Handle: handle}
	defer service.Close()
	return verifyWindowsRelayCapacityReadySCM(service, executable(), owner.root, active.process.wrapperPID)
}

// This operator action does not open Relay. First it publishes the next DRAIN
// command; after an exact Server DRAINED receipt it commits the next policy and records that
// commit. All Server observation waits happen before the Host operation lock.
func (owner *windowsRelayResidentOwner) commitSuccessorCapacityPolicyNative(ctx context.Context,
	raw string, authorized func() bool) ([]byte, error) {
	if owner != nil {
		owner.capacitySuccessorPolicyStage.Store(1)
	}
	command, valid := parseWindowsRelayCapacitySuccessorCommand(raw, "commit-successor-policy-native")
	if !valid || owner == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil ||
		authorized == nil || !authorized() {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	if command.Mode == "live-authority" {
		return owner.commitLiveAuthorityCapacityPolicyNative(ctx, command, authorized)
	}
	owner.capacitySuccessorPolicyStage.Store(2)
	active := owner.communityCurrent.Load()
	if active == nil || active.session == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(3)
	current, err := owner.inspectInstalledPlanWithStage(ctx, func(stage uint32) {
		// Keep the worker stage visible if successor recovery cannot qualify
		// the installed plan.
		owner.capacitySuccessorPolicyStage.Store(100 + stage)
	})
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	if !windowsRelayCapacitySameNativePlan(active.plan, current) {
		owner.capacitySuccessorPolicyStage.Store(35)
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(4)
	proof, err := owner.awaitFreshSuccessorPredecessorObservation(ctx, active.plan.binding)
	if err != nil || proof.active != active || proof.snapshot == nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(5)
	active.session.mu.Lock()
	secret, runtime := active.session.secret, active.session.runtimeID
	issued := active.session.issued && active.session.genesis == "" && active.session.capacityNonce == ""
	active.session.mu.Unlock()
	defer clear(secret[:])
	if !issued || secret == [32]byte{} {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(6)
	active.session.mu.Lock()
	observedRaw := bytes.Clone(active.session.capacityObserved)
	observedSequence := active.session.capacitySequence
	active.session.mu.Unlock()
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	sessionNonce := hex.EncodeToString(mac.Sum(nil))
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(7)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(8)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	defer lease.close()
	owner.capacitySuccessorPolicyStage.Store(9)
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, command.Project, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	schema, err := openWindowsRelayCapacitySchemaJournal(identity, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	if phase, _, readErr := schema.read(); readErr != nil || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	defer clear(policy.key[:])
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(10)
	selected, err := readWindowsRelayCapacitySelectedPlan(control, user.User.Sid, command.RelayID, command.Generation)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(11)
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	selectedBudgets, budgetErr := json.Marshal(selected["brokerBudgets"])
	if json.Unmarshal(observedRaw, &observation) != nil || observation.WireVersion != "3" ||
		budgetErr != nil || !bytes.Equal(observation.BrokerBudgets, selectedBudgets) ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(12)
	closed, previous, priorRevision, ok := windowsRelayCapacitySuccessorPredecessor(records, proof, epoch, policy, selected)
	if !ok || windowsRelayCapacityRecordString(closed, "restartSessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(closed, "restartBrokerBudgetDigest") !=
			windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", observation.BrokerBudgets) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(13)
	if !windowsRelayCapacitySuccessorResourcesClaimed(lease, user.User.Sid, active, closed,
		proof, selected, sessionNonce) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(14)
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	if phase != "RESTART_CLOSED" && phase != "DRAIN_INTENT" && phase != "DRAINED" && phase != "POLICY_COMMITTED" {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	stillCurrent := func() bool {
		currentEpoch, e := windowsRelayCapacityPinnedProcessEpoch(active)
		return e == nil && currentEpoch["serverPID"] == epoch["serverPID"] &&
			currentEpoch["serverCreatedFiletime"] == epoch["serverCreatedFiletime"] &&
			authorized() && ctx.Err() == nil && owner.life.Err() == nil &&
			owner.communityCurrent.Load() == active && active.live() &&
			windowsRelayCapacitySuccessorReadySCM(owner, active) &&
			time.Since(proof.snapshot.seenAt) >= 0 && time.Since(proof.snapshot.seenAt) <= 5*time.Second &&
			proof.snapshot == active.session.populatedSnapshot.Load() &&
			windowsRelaySameSignedCapacityObservation(active.session, observedSequence, observedRaw) &&
			proof.snapshot.matchesStoredCommand(closed["command"].(map[string]any),
				proof.snapshot.cRevision, proof.snapshot.cDigest) &&
			windowsRelayCapacitySuccessorCurrentF(owner.root, control, command.Project,
				command.RelayID, command.Generation, proof.snapshot.f)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(15)
	var planned map[string]any
	if phase == "RESTART_CLOSED" {
		owner.capacitySuccessorPolicyStage.Store(16)
		state, revision, stateErr := policy.storageState()
		if stateErr != nil || state != "READY" || revision != priorRevision {
			return nil, errWindowsRelayCapacitySuccessorPolicy
		}
		var operation [32]byte
		if _, err := rand.Read(operation[:]); err != nil || operation == [32]byte{} {
			return nil, errWindowsRelayCapacitySuccessorPolicy
		}
		operationID := hex.EncodeToString(operation[:])
		digest, err := windowsRelayCapacityNextPolicyDigest(identity.record, policy, previous,
			priorRevision, proof.snapshot.f.digest, operationID)
		if err != nil {
			return nil, errWindowsRelayCapacitySuccessorPolicy
		}
		planned = map[string]any{"wireVersion": "1", "commandRevision": strconv.FormatUint(priorRevision*2+1, 10), "operationID": operationID,
			"desiredState": "DRAIN", "hostAuthorityID": identity.record.HostAuthorityID,
			"authorityEpoch": identity.record.AuthorityEpoch, "hostAuthorityHead": proof.snapshot.f.digest,
			"relayID": command.RelayID, "relayGeneration": command.Generation,
			"capacityRevision": strconv.FormatUint(priorRevision+1, 10),
			"policyDigest":     digest, "runtimeInstanceID": runtime, "sessionNonce": sessionNonce}
		owner.capacitySuccessorPolicyStage.Store(17)
		_, err = journal.appendLocked(lease, "DRAIN_INTENT", planned, proof.snapshot.cRevision,
			proof.snapshot.cDigest, func(_ map[string]any, revision, digest string) bool {
				return revision == proof.snapshot.cRevision && digest == proof.snapshot.cDigest && stillCurrent()
			}, func(next string, candidate map[string]any) bool {
				return next == "DRAIN_INTENT" && windowsRelayCapacitySameCommand(candidate, planned) && stillCurrent()
			})
		if err != nil {
			return nil, errWindowsRelayCapacitySuccessorPolicy
		}
		owner.capacitySuccessorPolicyStage.Store(23)
		return json.Marshal(map[string]string{"phase": "WAIT_DRAINED", "operationID": operationID})
	}
	owner.capacitySuccessorPolicyStage.Store(18)
	planned, ok = last["command"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(planned, "commandRevision") != strconv.FormatUint(priorRevision*2+1, 10) ||
		windowsRelayCapacityRecordString(planned, "capacityRevision") != strconv.FormatUint(priorRevision+1, 10) ||
		windowsRelayCapacityRecordString(planned, "desiredState") != "DRAIN" ||
		windowsRelayCapacityRecordString(planned, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(planned, "sessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(planned, "hostAuthorityHead") != proof.snapshot.f.digest ||
		windowsRelayCapacityRecordString(last, "observedServerRevision") != proof.snapshot.cRevision ||
		windowsRelayCapacityRecordString(last, "observedServerDigest") != proof.snapshot.cDigest {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(19)
	digest, err := windowsRelayCapacityNextPolicyDigest(identity.record, policy, previous,
		priorRevision, proof.snapshot.f.digest, windowsRelayCapacityRecordString(planned, "operationID"))
	if err != nil || digest != windowsRelayCapacityRecordString(planned, "policyDigest") {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	if phase == "DRAIN_INTENT" {
		owner.capacitySuccessorPolicyStage.Store(23)
		return json.Marshal(map[string]string{"phase": "WAIT_DRAINED",
			"operationID": windowsRelayCapacityRecordString(planned, "operationID")})
	}
	owner.capacitySuccessorPolicyStage.Store(20)
	limits := selected["limits"].(map[string]any)
	operatorPlan := selected["operatorPlan"].(map[string]any)
	committed, err := policy.commitAfterDrainedLocked(lease, identity, schema, command.RelayID,
		command.Generation, proof.snapshot.f.revision, proof.snapshot.f.operation, proof.snapshot.f.digest,
		windowsRelayCapacityRecordString(planned, "operationID"), priorRevision, limits, operatorPlan,
		func(revision, operation, digest string) bool {
			return revision == proof.snapshot.f.revision && operation == proof.snapshot.f.operation &&
				digest == proof.snapshot.f.digest && stillCurrent()
		}, func(digest string) bool {
			return digest == windowsRelayCapacityRecordString(planned, "policyDigest") &&
				(phase == "DRAINED" || phase == "POLICY_COMMITTED") && stillCurrent()
		})
	if err != nil || committed != digest || !journal.policyMatches(planned) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorPolicyStage.Store(21)
	if phase == "DRAINED" {
		if _, err = journal.appendLocked(lease, "POLICY_COMMITTED", planned,
			proof.snapshot.cRevision, proof.snapshot.cDigest, nil,
			func(next string, candidate map[string]any) bool {
				return next == "POLICY_COMMITTED" && windowsRelayCapacitySameCommand(candidate, planned) && stillCurrent()
			}); err != nil {
			return nil, errWindowsRelayCapacitySuccessorPolicy
		}
	}
	owner.capacitySuccessorPolicyStage.Store(23)
	return json.Marshal(map[string]string{"phase": "POLICY_COMMITTED_RELAY_CLOSED",
		"operationID": windowsRelayCapacityRecordString(planned, "operationID"), "policyDigest": digest})
}

// The next OPEN command is an operator intent only. Server must still obtain its
// independent Host proof and append closed S/C before Relay can run.
func (owner *windowsRelayResidentOwner) beginSuccessorCapacityOpenNative(ctx context.Context,
	raw string, authorized func() bool) ([]byte, error) {
	if owner != nil {
		owner.capacitySuccessorOpenStage.Store(1)
	}
	command, valid := parseWindowsRelayCapacitySuccessorCommand(raw, "begin-successor-open-native")
	if !valid || owner == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil ||
		authorized == nil || !authorized() {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	if command.Mode == "live-authority" {
		return owner.beginLiveAuthorityCapacityOpenNative(ctx, command, authorized)
	}
	owner.capacitySuccessorOpenStage.Store(2)
	active := owner.communityCurrent.Load()
	if active == nil || active.session == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(3)
	current, err := owner.inspectInstalledPlan(ctx)
	if err != nil || !windowsRelayCapacitySameNativePlan(active.plan, current) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(4)
	proof, err := owner.awaitFreshSuccessorPredecessorObservation(ctx, active.plan.binding)
	if err != nil || proof.active != active || proof.snapshot == nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(5)
	active.session.mu.Lock()
	secret, runtime := active.session.secret, active.session.runtimeID
	issued := active.session.issued && active.session.genesis == "" && active.session.capacityNonce == ""
	observed := bytes.Clone(active.session.capacityObserved)
	sequence := active.session.capacitySequence
	active.session.mu.Unlock()
	defer clear(secret[:])
	if !issued || secret == [32]byte{} || sequence != proof.snapshot.sequence {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(6)
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	sessionNonce := hex.EncodeToString(mac.Sum(nil))
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	defer lease.close()
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, command.Project, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	defer clear(policy.key[:])
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(7)
	selected, err := readWindowsRelayCapacitySelectedPlan(control, user.User.Sid, command.RelayID, command.Generation)
	if err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	selectedBudgets, budgetErr := json.Marshal(selected["brokerBudgets"])
	if json.Unmarshal(observed, &observation) != nil || observation.WireVersion != "3" ||
		budgetErr != nil || !bytes.Equal(observation.BrokerBudgets, selectedBudgets) ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	closed, _, priorRevision, ok := windowsRelayCapacitySuccessorPredecessor(records, proof, epoch, policy, selected)
	if !ok || windowsRelayCapacityRecordString(closed, "restartSessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(closed, "restartBrokerBudgetDigest") !=
			windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", observation.BrokerBudgets) ||
		!windowsRelayCapacitySuccessorResourcesClaimed(lease, user.User.Sid, active, closed,
			proof, selected, sessionNonce) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	state, revision, err := policy.storageState()
	if err != nil || state != "READY" || revision != priorRevision+1 {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(8)
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	if phase != "POLICY_COMMITTED" && phase != "OPEN_INTENT" {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	prior, ok := last["command"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(prior, "capacityRevision") != strconv.FormatUint(priorRevision+1, 10) ||
		windowsRelayCapacityRecordString(prior, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(prior, "sessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(prior, "hostAuthorityHead") != proof.snapshot.f.digest ||
		windowsRelayCapacityRecordString(last, "observedServerRevision") != proof.snapshot.cRevision ||
		windowsRelayCapacityRecordString(last, "observedServerDigest") != proof.snapshot.cDigest ||
		!journal.policyMatches(prior) {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	stillCurrent := func() bool {
		actual, epochErr := windowsRelayCapacityPinnedProcessEpoch(active)
		return epochErr == nil && actual["serverPID"] == epoch["serverPID"] &&
			actual["serverCreatedFiletime"] == epoch["serverCreatedFiletime"] &&
			authorized() && ctx.Err() == nil && owner.life.Err() == nil &&
			owner.communityCurrent.Load() == active && active.live() &&
			windowsRelayCapacitySuccessorReadySCM(owner, active) &&
			time.Since(proof.snapshot.seenAt) >= 0 && time.Since(proof.snapshot.seenAt) <= 5*time.Second &&
			proof.snapshot == active.session.populatedSnapshot.Load() &&
			windowsRelaySameSignedCapacityObservation(active.session, sequence, observed) &&
			proof.snapshot.matchesStoredCommand(closed["command"].(map[string]any),
				proof.snapshot.cRevision, proof.snapshot.cDigest) &&
			windowsRelayCapacitySuccessorCurrentF(owner.root, control, command.Project,
				command.RelayID, command.Generation, proof.snapshot.f)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(9)
	if phase == "OPEN_INTENT" {
		if windowsRelayCapacityRecordString(prior, "commandRevision") != strconv.FormatUint(priorRevision*2+2, 10) ||
			windowsRelayCapacityRecordString(prior, "desiredState") != "OPEN" {
			return nil, errWindowsRelayCapacitySuccessorPolicy
		}
		owner.capacitySuccessorOpenStage.Store(13)
		return json.Marshal(map[string]string{"phase": "OPEN_INTENT_RELAY_CLOSED",
			"operationID": windowsRelayCapacityRecordString(prior, "operationID")})
	}
	if windowsRelayCapacityRecordString(prior, "commandRevision") != strconv.FormatUint(priorRevision*2+1, 10) ||
		windowsRelayCapacityRecordString(prior, "desiredState") != "DRAIN" {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(10)
	var operation [32]byte
	if _, err := rand.Read(operation[:]); err != nil || operation == [32]byte{} {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	next := make(map[string]any, len(prior))
	for key, value := range prior {
		next[key] = value
	}
	next["desiredState"] = "OPEN"
	next["commandRevision"] = strconv.FormatUint(priorRevision*2+2, 10)
	next["operationID"] = hex.EncodeToString(operation[:])
	if !journal.policyMatches(next) || !stillCurrent() {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(11)
	if _, err = journal.appendLocked(lease, "OPEN_INTENT", next,
		proof.snapshot.cRevision, proof.snapshot.cDigest, nil,
		func(nextPhase string, candidate map[string]any) bool {
			return nextPhase == "OPEN_INTENT" && windowsRelayCapacitySameCommand(candidate, next) && stillCurrent()
		}); err != nil {
		return nil, errWindowsRelayCapacitySuccessorPolicy
	}
	owner.capacitySuccessorOpenStage.Store(13)
	return json.Marshal(map[string]string{"phase": "OPEN_INTENT_RELAY_CLOSED",
		"operationID": hex.EncodeToString(operation[:])})
}

// The same authenticated wire operation confirms the next OPEN command only
// after Server has committed a fresh, closed S/C. A retry proves the same process.
func (owner *windowsRelayResidentOwner) handleWindowsRelayNativeSuccessorOpenConfirm(ctx context.Context,
	active *windowsRelayPinnedCommunitySession, raw []byte, live func() bool,
	hostOwner *windows.SID, artifactSHA string) ([]byte, error) {
	if owner != nil {
		owner.capacityOpenConfirmStage.Store(1)
	}
	if owner == nil || active == nil || active.session == nil || ctx == nil || ctx.Err() != nil ||
		live == nil || !live() || hostOwner == nil || !hostOwner.IsValid() ||
		len(raw) > windowsRelayFrameLimit || rejectDuplicateJSON(raw) != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	var req windowsRelayCapacityOpenConfirmRequest
	if json.Unmarshal(raw, &req) != nil || req.Operation != "capacity-open-confirm" ||
		!windowsRelayCapacityRecordHex(req.Nonce, false) ||
		!windowsRelayCapacityRecordHex(req.ObservationNonce, false) ||
		!windowsRelayCapacityRecordHex(req.CommandDigest, false) ||
		!windowsRelayCapacityRecordHex(req.OperationID, false) ||
		!windowsRelayCapacityRecordHex(req.MAC, false) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	canonical, _ := json.Marshal(req)
	if !bytes.Equal(canonical, raw) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	commandRevision, valid := windowsRelayCapacityRecordDecimal(req.CommandRevision, true)
	if !valid || commandRevision < 4 || commandRevision%2 != 0 {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	capacityRevision := commandRevision / 2
	owner.capacityOpenConfirmStage.Store(2)
	session := active.session
	session.mu.Lock()
	runtime, binding, secret := session.runtimeID, session.binding, session.secret
	issued := session.issued && session.genesis == "" && session.capacityNonce == "" &&
		session.capacityObservedNonce == req.ObservationNonce
	observed := bytes.Clone(session.capacityObserved)
	sequence, seenAt := session.capacitySequence, session.capacitySeenAt
	if issued {
		session.capacityObservedNonce = ""
	}
	session.mu.Unlock()
	defer clear(secret[:])
	if !issued || req.RuntimeInstanceID != runtime || secret == [32]byte{} ||
		owner.communityCurrent.Load() != active || !active.live() ||
		time.Since(seenAt) < 0 || time.Since(seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	want, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityOpenConfirmRequestDomain,
		windowsRelayCapacityOpenConfirmRequestFields(req))
	claimed, decodeErr := hex.DecodeString(req.MAC)
	if err != nil || decodeErr != nil || !hmac.Equal(want, claimed) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	snapshot := windowsRelayCapacityParsePopulatedSnapshot(observed, binding, sequence, seenAt)
	if snapshot == nil || snapshot.cRevision != req.CommandRevision || snapshot.cDigest != req.CommandDigest {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	owner.capacityOpenConfirmStage.Store(3)
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	owner.capacityOpenConfirmStage.Store(4)
	defer lease.close()
	if artifactSHA != windowsRelayInstalledArtifactDigest(active.plan.imageSHA256) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, binding.Project, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	schema, err := openWindowsRelayCapacitySchemaJournal(identity, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	schemaPhase, schemaRecord, err := schema.read()
	if err != nil || schemaPhase != "SCHEMA_CONFIRMED" || schemaRecord == nil ||
		schemaRecord.Project != binding.Project || schemaRecord.RelayID != binding.RelayID ||
		schemaRecord.Generation != binding.Generation ||
		schemaRecord.HostAuthorityID != identity.record.HostAuthorityID ||
		schemaRecord.AuthorityEpoch != identity.record.AuthorityEpoch {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	defer clear(policy.key[:])
	state, revision, err := policy.storageState()
	if err != nil || state != "READY" || revision != capacityRevision {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, hostOwner)
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) < 9 {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	owner.capacityOpenConfirmStage.Store(5)
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	command, ok := last["command"].(map[string]any)
	if !ok || (phase != "OPEN_INTENT" && phase != "OPEN_CONFIRMED") ||
		windowsRelayCapacityRecordString(command, "commandRevision") != req.CommandRevision ||
		windowsRelayCapacityRecordString(command, "capacityRevision") != strconv.FormatUint(capacityRevision, 10) ||
		windowsRelayCapacityRecordString(command, "desiredState") != "OPEN" ||
		windowsRelayCapacityRecordString(command, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(command, "operationID") != req.OperationID ||
		windowsRelayCapacityRecordString(last, "commandDigest") != req.CommandDigest ||
		!snapshot.matchesCommand(command, req.CommandRevision, req.CommandDigest) ||
		!journal.policyMatches(command) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	sourceIndex := len(records) - 5
	if phase == "OPEN_CONFIRMED" {
		sourceIndex--
	}
	if sourceIndex < 0 {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	source := records[sourceIndex]
	sourcePhase := windowsRelayCapacityRecordString(source, "phase")
	for index, expected := range []string{"DRAIN_INTENT", "DRAINED", "POLICY_COMMITTED"} {
		if windowsRelayCapacityRecordString(records[sourceIndex+1+index], "phase") != expected {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
	}
	switch sourcePhase {
	case "RESTART_CLOSED":
		previous, previousOK := source["command"].(map[string]any)
		if !previousOK || commandRevision != capacityRevision*2 ||
			windowsRelayCapacityRecordString(previous, "commandRevision") != strconv.FormatUint((capacityRevision-1)*2, 10) ||
			windowsRelayCapacityRecordString(previous, "capacityRevision") != strconv.FormatUint(capacityRevision-1, 10) ||
			windowsRelayCapacityRecordString(previous, "desiredState") != "OPEN" ||
			!windowsRelayCapacityRestartEpochMatches(source, epoch) ||
			windowsRelayCapacityRecordString(source, "restartRuntimeInstanceID") != runtime ||
			windowsRelayCapacityRecordString(source, "restartSessionNonce") != windowsRelayCapacityRecordString(command, "sessionNonce") ||
			windowsRelayCapacityRecordString(source, "restartFRevision") != snapshot.f.revision ||
			windowsRelayCapacityRecordString(source, "restartFOperation") != snapshot.f.operation ||
			windowsRelayCapacityRecordString(source, "restartFHead") != snapshot.f.digest {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
	case "OPEN_CONFIRMED":
		previous, ok := source["command"].(map[string]any)
		if !ok || windowsRelayCapacityRecordString(source, "schemaVersion") != "2" ||
			windowsRelayCapacityRecordString(previous, "commandRevision") !=
				strconv.FormatUint(commandRevision-2, 10) ||
			windowsRelayCapacityRecordString(previous, "capacityRevision") !=
				strconv.FormatUint(capacityRevision-1, 10) ||
			windowsRelayCapacityRecordString(previous, "runtimeInstanceID") != runtime ||
			windowsRelayCapacityRecordString(previous, "sessionNonce") !=
				windowsRelayCapacityRecordString(command, "sessionNonce") ||
			windowsRelayCapacityRecordString(previous, "hostAuthorityHead") == snapshot.f.digest {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
		for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
			if windowsRelayCapacityRecordString(source, field) != epoch[field] {
				return nil, errWindowsRelayCapacityOpenConfirm
			}
		}
	default:
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	owner.capacityOpenConfirmStage.Store(6)
	policies, err := policy.read("policy")
	if err != nil || len(policies) != int(capacityRevision) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	currentPolicy, err := windowsRelayCapacityDecodeRecord(policies[capacityRevision-1])
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	if sourcePhase == "RESTART_CLOSED" {
		priorPolicy, priorErr := windowsRelayCapacityDecodeRecord(policies[capacityRevision-2])
		previous := source["command"].(map[string]any)
		if priorErr != nil || windowsRelayCapacityVerifyPolicy(priorPolicy, policy.key) != nil ||
			windowsRelayCapacityRecordString(priorPolicy, "policyDigest") != windowsRelayCapacityRecordString(previous, "policyDigest") ||
			!windowsRelayCapacityLiveFDescendsPolicy(owner.root, control, binding.Project,
				binding.RelayID, binding.Generation, policy, priorPolicy, capacityRevision-1,
				windowsRelayCapacityRecordString(previous, "hostAuthorityHead"), snapshot.f.digest) {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
	}
	heads, err := policy.read("head")
	if err != nil || len(heads) != int(capacityRevision) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	head, err := windowsRelayCapacityDecodeRecord(heads[capacityRevision-1])
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	if sourcePhase == "OPEN_CONFIRMED" {
		priorPolicy, priorErr := windowsRelayCapacityDecodeRecord(policies[capacityRevision-2])
		previous := source["command"].(map[string]any)
		if priorErr != nil || windowsRelayCapacityRecordString(priorPolicy, "policyDigest") !=
			windowsRelayCapacityRecordString(previous, "policyDigest") ||
			!windowsRelayCapacityLiveFDescendsPolicy(owner.root, control, binding.Project,
				binding.RelayID, binding.Generation, policy, priorPolicy, capacityRevision-1,
				windowsRelayCapacityRecordString(previous, "hostAuthorityHead"), snapshot.f.digest) {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
	}
	projection, err := windowsRelayCapacityProjection(currentPolicy, head, policy.key)
	if err != nil || !windowsRelayCapacityMatchesProjection(snapshot.s, projection) {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	operatorPlan, planOK := currentPolicy["operatorPlan"].(map[string]any)
	if !planOK || json.Unmarshal(observed, &observation) != nil || observation.WireVersion != "3" ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) ||
		windowsRelayCapacityRecordDigest("pawtalk/relay-capacity/broker-budget/v1", observation.BrokerBudgets) !=
			windowsRelayCapacityRecordString(operatorPlan, "brokerBudgetDigest") {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	stillCurrent := func() bool {
		actual, epochErr := windowsRelayCapacityPinnedProcessEpoch(active)
		return epochErr == nil && actual["serverPID"] == epoch["serverPID"] &&
			actual["serverCreatedFiletime"] == epoch["serverCreatedFiletime"] &&
			owner.communityCurrent.Load() == active && active.live() && live() && ctx.Err() == nil &&
			windowsRelayCapacitySuccessorReadySCM(owner, active) &&
			windowsRelaySameSignedCapacityObservation(session, sequence, observed) &&
			windowsRelayCapacitySuccessorCurrentF(owner.root, control, binding.Project,
				binding.RelayID, binding.Generation, snapshot.f)
	}
	if !stillCurrent() {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	owner.capacityOpenConfirmStage.Store(7)
	if phase == "OPEN_INTENT" {
		if _, err = journal.appendLocked(lease, "OPEN_CONFIRMED", command,
			req.CommandRevision, req.CommandDigest,
			func(candidate map[string]any, revision, digest string) bool {
				return revision == req.CommandRevision && digest == req.CommandDigest &&
					snapshot.matchesCommand(candidate, revision, digest) && stillCurrent()
			}, func(next string, candidate map[string]any) bool {
				return next == "OPEN_CONFIRMED" && windowsRelayCapacitySameCommand(candidate, command) && stillCurrent()
			}, epoch); err != nil {
			return nil, errWindowsRelayCapacityOpenConfirm
		}
	} else if windowsRelayCapacityRecordString(last, "schemaVersion") != "2" ||
		windowsRelayCapacityRecordString(last, "serverPID") != epoch["serverPID"] ||
		windowsRelayCapacityRecordString(last, "serverCreatedFiletime") != epoch["serverCreatedFiletime"] ||
		windowsRelayCapacityRecordString(last, "serverServiceSID") != epoch["serverServiceSID"] ||
		windowsRelayCapacityRecordString(last, "serverImageSHA256") != epoch["serverImageSHA256"] {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	owner.capacityOpenConfirmStage.Store(8)
	response := windowsRelayCapacityOpenConfirmResponse{Operation: "capacity-open-confirm-result",
		Nonce: req.Nonce, ObservationNonce: req.ObservationNonce, RuntimeInstanceID: runtime,
		CommandDigest: req.CommandDigest, Phase: "OPEN_CONFIRMED"}
	responseMAC, err := windowsRelayHostFrameMAC(secret, windowsRelayCapacityOpenConfirmResponseDomain,
		windowsRelayCapacityOpenConfirmResponseFields(response))
	if err != nil {
		return nil, errWindowsRelayCapacityOpenConfirm
	}
	response.MAC = hex.EncodeToString(responseMAC)
	return json.Marshal(response)
}
