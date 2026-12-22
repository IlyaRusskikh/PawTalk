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
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

// A live F advance closes the former OPEN through signed IDLE. Reopening
// requires a new C and P, while the ordinary Community process stays pinned.
// This predecessor is the last confirmed OPEN in the same process, never a
// recovered or merely proposed command.
func windowsRelayCapacityLivePredecessor(records []map[string]any,
	proof windowsRelayFreshPopulatedObservation, epoch map[string]string,
	policy *windowsRelayCapacityPolicyJournal, selected map[string]any,
	runtime, sessionNonce string, diagnostic *uint32) (map[string]any, map[string]any, uint64, bool) {
	mark := func(stage uint32) {
		if diagnostic != nil {
			*diagnostic = stage
		}
	}
	mark(1)
	if len(records) < 5 || proof.snapshot == nil || policy == nil || selected == nil {
		return nil, nil, 0, false
	}
	mark(2)
	var confirmed map[string]any
	for index := len(records) - 1; index >= 0; index-- {
		if windowsRelayCapacityRecordString(records[index], "phase") == "OPEN_CONFIRMED" {
			confirmed = records[index]
			break
		}
	}
	if confirmed == nil || windowsRelayCapacityRecordString(confirmed, "schemaVersion") != "2" {
		return nil, nil, 0, false
	}
	mark(3)
	for _, field := range []string{"serverPID", "serverCreatedFiletime", "serverServiceSID", "serverImageSHA256"} {
		if windowsRelayCapacityRecordString(confirmed, field) != epoch[field] {
			return nil, nil, 0, false
		}
	}
	mark(4)
	old, ok := confirmed["command"].(map[string]any)
	if !ok {
		return nil, nil, 0, false
	}
	mark(41)
	if windowsRelayCapacityRecordString(old, "desiredState") != "OPEN" {
		return nil, nil, 0, false
	}
	mark(42)
	if windowsRelayCapacityRecordString(old, "runtimeInstanceID") != runtime {
		return nil, nil, 0, false
	}
	mark(43)
	if windowsRelayCapacityRecordString(old, "sessionNonce") != sessionNonce {
		return nil, nil, 0, false
	}
	mark(44)
	if windowsRelayCapacityRecordString(old, "hostAuthorityHead") == proof.snapshot.f.digest {
		return nil, nil, 0, false
	}
	mark(45)
	if !proof.snapshot.matchesStoredCommand(old, proof.snapshot.cRevision, proof.snapshot.cDigest) {
		// Keep the refusal exact. The numeric field position identifies which
		// signed C/S component diverged without exposing its value in Host status.
		for index, field := range windowsRelayCapacityCommandFields {
			if proof.snapshot.cCommand[field] != old[field] {
				mark(46 + uint32(index))
				return nil, nil, 0, false
			}
		}
		for index, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "policyDigest", "capacityRevision"} {
			if proof.snapshot.s[field] != windowsRelayCapacityRecordString(old, field) {
				mark(60 + uint32(index))
				return nil, nil, 0, false
			}
		}
		return nil, nil, 0, false
	}
	mark(5)
	previousRevision, ok := windowsRelayCapacityRecordDecimal(
		windowsRelayCapacityRecordString(old, "capacityRevision"), true)
	if !ok || previousRevision == 0 || previousRevision >= windowsRelayCapacityMaxInteger {
		return nil, nil, 0, false
	}
	mark(6)
	commandRevision, ok := windowsRelayCapacityRecordDecimal(
		windowsRelayCapacityRecordString(old, "commandRevision"), true)
	if !ok || commandRevision != previousRevision*2 {
		return nil, nil, 0, false
	}
	mark(7)
	policies, err := policy.read("policy")
	if err != nil || len(policies) < int(previousRevision) || len(policies) > int(previousRevision)+1 {
		return nil, nil, 0, false
	}
	mark(8)
	previous, err := windowsRelayCapacityDecodeRecord(policies[previousRevision-1])
	if err != nil || windowsRelayCapacityVerifyPolicy(previous, policy.key) != nil ||
		windowsRelayCapacityRecordString(previous, "policyDigest") !=
			windowsRelayCapacityRecordString(old, "policyDigest") {
		return nil, nil, 0, false
	}
	mark(9)
	heads, err := policy.read("head")
	if err != nil || len(heads) < int(previousRevision) || len(heads) > int(previousRevision)+1 {
		return nil, nil, 0, false
	}
	mark(10)
	head, err := windowsRelayCapacityDecodeRecord(heads[previousRevision-1])
	if err != nil {
		return nil, nil, 0, false
	}
	mark(11)
	projection, err := windowsRelayCapacityProjection(previous, head, policy.key)
	if err != nil || !windowsRelayCapacityMatchesProjection(proof.snapshot.s, projection) {
		return nil, nil, 0, false
	}
	mark(12)
	for _, field := range []string{"limits", "operatorPlan"} {
		mark(13)
		before, beforeErr := json.Marshal(previous[field])
		chosen, chosenErr := json.Marshal(selected[field])
		if beforeErr != nil || chosenErr != nil || !bytes.Equal(before, chosen) {
			return nil, nil, 0, false
		}
	}
	mark(14)
	return confirmed, previous, previousRevision, true
}

func windowsRelayCapacityLiveFDescendsPolicy(root, control, project, relayID, generation string,
	policy *windowsRelayCapacityPolicyJournal, previous map[string]any,
	previousRevision uint64, oldF, currentF string) bool {
	if policy == nil || previousRevision == 0 || oldF == currentF {
		return false
	}
	anchors, err := policy.read("anchor")
	if err != nil || len(anchors) < int(previousRevision) {
		return false
	}
	anchor, err := windowsRelayCapacityDecodeRecord(anchors[previousRevision-1])
	if err != nil || windowsRelayCapacityVerifyAnchor(anchor, previous, policy.key) != nil ||
		windowsRelayCapacityRecordString(anchor, "anchorFHead") != oldF {
		return false
	}
	directory, err := openWindowsRelayFloorDirectoryReadOnly(control, windowsRelayFloorControlSecurity)
	if err != nil {
		return false
	}
	defer directory.close()
	floor, err := directory.readHostVerifiedSnapshot(root)
	if err != nil {
		return false
	}
	view, err := windowsRelayCapacityProveFloorAncestor(floor, project, relayID, generation, anchor)
	return err == nil && view.Authority.Committed.Digest == currentF && view.Authority.Pending == nil
}

// An authority mutation may advance F again while the former C is confirmed.
// Once a new DRAIN has been published, another F advance would orphan the
// pending command. Hold the same Host operation lock at this decision point.
func windowsRelayCapacityAllowsFTransitionLocked(lease *windowsRelayHostOperationLease,
	project string, hostOwner *windows.SID) bool {
	if lease == nil || hostOwner == nil {
		return false
	}
	commandRoot, valid := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityCommandRoot)
	if !valid {
		return false
	}
	if _, err := os.Lstat(commandRoot); errors.Is(err, os.ErrNotExist) {
		return true
	} else if err != nil {
		return false
	}
	identity, err := openWindowsRelayCapacityHostIdentity(lease.control, project, hostOwner)
	if err != nil {
		return false
	}
	journal, err := openWindowsRelayCapacityCommandJournal(lease.control, identity, hostOwner)
	if err != nil {
		return false
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	return err == nil && len(records) != 0 &&
		windowsRelayCapacityRecordString(records[len(records)-1], "phase") == "OPEN_CONFIRMED"
}

// The restart successor has its own one-use F permit while the command
// journal is RESTART_F_INTENT. Permit only that exact renewal operation;
// unrelated F mutations must wait for a newly confirmed OPEN.
func windowsRelayCapacityAllowsRestartFTransitionLocked(lease *windowsRelayHostOperationLease,
	request windowsRelayDenyTransitionRequest, runtimeInstanceID string, hostOwner *windows.SID) bool {
	return windowsRelayCapacityRestartFTransitionDenialLocked(lease, request, runtimeInstanceID, hostOwner) == 0
}

// Diagnostic codes identify the rejected invariant without logging any Host
// head, device identity, command, credential or key material.
func windowsRelayCapacityRestartFTransitionDenialLocked(lease *windowsRelayHostOperationLease,
	request windowsRelayDenyTransitionRequest, runtimeInstanceID string, hostOwner *windows.SID) uint32 {
	if lease == nil || hostOwner == nil || request.Change != nil ||
		request.Successor.Revision != request.Predecessor.Revision+1 {
		return 1
	}
	identity, err := openWindowsRelayCapacityHostIdentity(lease.control, request.Project, hostOwner)
	if err != nil {
		return 2
	}
	journal, err := openWindowsRelayCapacityCommandJournal(lease.control, identity, hostOwner)
	if err != nil {
		return 3
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return 4
	}
	last := records[len(records)-1]
	if windowsRelayCapacityRecordString(last, "phase") != "RESTART_F_INTENT" {
		return 5
	}
	// The 64-character runtime instance belongs to the Host command channel. The
	// signed request's 32-character RuntimeID is the Server binding and was already
	// checked against session.binding by the wire verifier.
	if windowsRelayCapacityRecordString(last, "restartRuntimeInstanceID") != runtimeInstanceID {
		return 6
	}
	if windowsRelayCapacityRecordString(last, "restartSourceFRevision") !=
		strconv.FormatUint(request.Predecessor.Revision, 10) {
		return 7
	}
	if windowsRelayCapacityRecordString(last, "restartSourceFOperation") != request.Predecessor.Operation {
		return 8
	}
	if windowsRelayCapacityRecordString(last, "restartSourceFHead") != request.Predecessor.Digest {
		return 9
	}
	if windowsRelayCapacityRecordString(last, "renewOperationID") != request.Successor.Operation {
		return 10
	}
	return 0
}

func (owner *windowsRelayResidentOwner) commitLiveAuthorityCapacityPolicyNative(ctx context.Context,
	command windowsRelayCapacitySuccessorCommand, authorized func() bool) ([]byte, error) {
	denied := errWindowsRelayCapacitySuccessorPolicy
	detail := uint32(0)
	defer func() { owner.capacityLiveAuthorityDetail.Store(detail) }()
	active := owner.communityCurrent.Load()
	if active == nil || active.session == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, denied
	}
	detail = 1
	current, err := owner.inspectInstalledPlan(ctx)
	if err != nil || !windowsRelayCapacitySameNativePlan(active.plan, current) {
		return nil, denied
	}
	detail = 2
	proof, err := owner.awaitFreshPopulatedCapacityObservation(ctx, active.plan.binding)
	if err != nil || proof.active != active || proof.snapshot == nil {
		return nil, denied
	}
	detail = 3
	active.session.mu.Lock()
	secret, runtime := active.session.secret, active.session.runtimeID
	issued := active.session.issued && active.session.genesis == "" && active.session.capacityNonce == ""
	observed := bytes.Clone(active.session.capacityObserved)
	sequence := active.session.capacitySequence
	active.session.mu.Unlock()
	defer clear(secret[:])
	if !issued || secret == [32]byte{} || sequence != proof.snapshot.sequence {
		return nil, denied
	}
	detail = 4
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	sessionNonce := hex.EncodeToString(mac.Sum(nil))
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, denied
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return nil, denied
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, denied
	}
	defer lease.close()
	detail = 5
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, command.Project, user.User.Sid)
	if err != nil {
		return nil, denied
	}
	schema, err := openWindowsRelayCapacitySchemaJournal(identity, user.User.Sid)
	if err != nil {
		return nil, denied
	}
	if phase, _, readErr := schema.read(); readErr != nil || phase != "SCHEMA_CONFIRMED" {
		return nil, denied
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, user.User.Sid)
	if err != nil {
		return nil, denied
	}
	defer clear(policy.key[:])
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, user.User.Sid)
	if err != nil {
		return nil, denied
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, denied
	}
	selected, err := readWindowsRelayCapacitySelectedPlan(control, user.User.Sid, command.RelayID, command.Generation)
	if err != nil {
		return nil, denied
	}
	detail = 6
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	selectedBudgets, budgetErr := json.Marshal(selected["brokerBudgets"])
	if json.Unmarshal(observed, &observation) != nil || observation.WireVersion != "3" ||
		budgetErr != nil || !bytes.Equal(observation.BrokerBudgets, selectedBudgets) ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) {
		return nil, denied
	}
	detail = 7
	var predecessorDetail uint32
	confirmed, previous, previousRevision, ok := windowsRelayCapacityLivePredecessor(records,
		proof, epoch, policy, selected, runtime, sessionNonce, &predecessorDetail)
	if !ok {
		detail = 70 + predecessorDetail
		return nil, denied
	}
	detail = 8
	old := confirmed["command"].(map[string]any)
	if !windowsRelayCapacityLiveFDescendsPolicy(owner.root, control, command.Project,
		command.RelayID, command.Generation, policy, previous, previousRevision,
		windowsRelayCapacityRecordString(old, "hostAuthorityHead"), proof.snapshot.f.digest) {
		return nil, denied
	}
	detail = 9
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	if phase != "OPEN_CONFIRMED" && phase != "DRAIN_INTENT" && phase != "DRAINED" && phase != "POLICY_COMMITTED" {
		return nil, denied
	}
	if phase == "OPEN_CONFIRMED" && last != nil &&
		windowsRelayCapacityRecordString(last, "recordDigest") != windowsRelayCapacityRecordString(confirmed, "recordDigest") {
		return nil, denied
	}
	detail = 10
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
			proof.snapshot.matchesStoredCommand(old, proof.snapshot.cRevision, proof.snapshot.cDigest) &&
			windowsRelayCapacitySuccessorCurrentF(owner.root, control, command.Project,
				command.RelayID, command.Generation, proof.snapshot.f)
	}
	if !stillCurrent() {
		return nil, denied
	}
	detail = 11
	var planned map[string]any
	if phase == "OPEN_CONFIRMED" {
		state, revision, stateErr := policy.storageState()
		if stateErr != nil {
			detail = 110
			return nil, denied
		}
		if state != "READY" {
			detail = 111
			return nil, denied
		}
		if revision != previousRevision {
			detail = 112
			return nil, denied
		}
		detail = 12
		var operation [32]byte
		if _, err := rand.Read(operation[:]); err != nil || operation == [32]byte{} {
			return nil, denied
		}
		operationID := hex.EncodeToString(operation[:])
		digest, err := windowsRelayCapacityNextPolicyDigest(identity.record, policy, previous,
			previousRevision, proof.snapshot.f.digest, operationID)
		if err != nil {
			return nil, denied
		}
		detail = 13
		planned = make(map[string]any, len(old))
		for key, value := range old {
			planned[key] = value
		}
		planned["commandRevision"] = strconv.FormatUint(previousRevision*2+1, 10)
		planned["capacityRevision"] = strconv.FormatUint(previousRevision+1, 10)
		planned["desiredState"] = "DRAIN"
		planned["operationID"] = operationID
		planned["policyDigest"] = digest
		planned["hostAuthorityHead"] = proof.snapshot.f.digest
		_, err = journal.appendLocked(lease, "DRAIN_INTENT", planned,
			proof.snapshot.cRevision, proof.snapshot.cDigest,
			func(candidate map[string]any, revision, digest string) bool {
				return revision == proof.snapshot.cRevision && digest == proof.snapshot.cDigest &&
					proof.snapshot.matchesStoredCommand(old, revision, digest) && stillCurrent()
			}, func(next string, candidate map[string]any) bool {
				return next == "DRAIN_INTENT" && windowsRelayCapacitySameCommand(candidate, planned) && stillCurrent()
			})
		if err != nil {
			return nil, denied
		}
		detail = 14
		return json.Marshal(map[string]string{"phase": "WAIT_DRAINED", "operationID": operationID})
	}
	planned, ok = last["command"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(planned, "commandRevision") !=
		strconv.FormatUint(previousRevision*2+1, 10) ||
		windowsRelayCapacityRecordString(planned, "capacityRevision") !=
			strconv.FormatUint(previousRevision+1, 10) ||
		windowsRelayCapacityRecordString(planned, "desiredState") != "DRAIN" ||
		windowsRelayCapacityRecordString(planned, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(planned, "sessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(planned, "hostAuthorityHead") != proof.snapshot.f.digest ||
		windowsRelayCapacityRecordString(last, "observedServerRevision") != proof.snapshot.cRevision ||
		windowsRelayCapacityRecordString(last, "observedServerDigest") != proof.snapshot.cDigest {
		return nil, denied
	}
	digest, err := windowsRelayCapacityNextPolicyDigest(identity.record, policy, previous,
		previousRevision, proof.snapshot.f.digest, windowsRelayCapacityRecordString(planned, "operationID"))
	if err != nil || digest != windowsRelayCapacityRecordString(planned, "policyDigest") {
		return nil, denied
	}
	if phase == "DRAIN_INTENT" {
		return json.Marshal(map[string]string{"phase": "WAIT_DRAINED",
			"operationID": windowsRelayCapacityRecordString(planned, "operationID")})
	}
	limits := selected["limits"].(map[string]any)
	operatorPlan := selected["operatorPlan"].(map[string]any)
	committed, err := policy.commitAfterDrainedLocked(lease, identity, schema, command.RelayID,
		command.Generation, proof.snapshot.f.revision, proof.snapshot.f.operation, proof.snapshot.f.digest,
		windowsRelayCapacityRecordString(planned, "operationID"), previousRevision, limits, operatorPlan,
		func(revision, operation, digest string) bool {
			return revision == proof.snapshot.f.revision && operation == proof.snapshot.f.operation &&
				digest == proof.snapshot.f.digest && stillCurrent()
		}, func(digest string) bool {
			return digest == windowsRelayCapacityRecordString(planned, "policyDigest") &&
				(phase == "DRAINED" || phase == "POLICY_COMMITTED") && stillCurrent()
		})
	if err != nil || committed != digest || !journal.policyMatches(planned) {
		return nil, denied
	}
	if phase == "DRAINED" {
		if _, err := journal.appendLocked(lease, "POLICY_COMMITTED", planned,
			proof.snapshot.cRevision, proof.snapshot.cDigest, nil,
			func(next string, candidate map[string]any) bool {
				return next == "POLICY_COMMITTED" && windowsRelayCapacitySameCommand(candidate, planned) && stillCurrent()
			}); err != nil {
			return nil, denied
		}
	}
	return json.Marshal(map[string]string{"phase": "POLICY_COMMITTED_RELAY_CLOSED",
		"operationID": windowsRelayCapacityRecordString(planned, "operationID"), "policyDigest": digest})
}

func (owner *windowsRelayResidentOwner) beginLiveAuthorityCapacityOpenNative(ctx context.Context,
	command windowsRelayCapacitySuccessorCommand, authorized func() bool) ([]byte, error) {
	denied := errWindowsRelayCapacitySuccessorPolicy
	active := owner.communityCurrent.Load()
	if active == nil || active.session == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, denied
	}
	current, err := owner.inspectInstalledPlan(ctx)
	if err != nil || !windowsRelayCapacitySameNativePlan(active.plan, current) {
		return nil, denied
	}
	proof, err := owner.awaitFreshPopulatedCapacityObservation(ctx, active.plan.binding)
	if err != nil || proof.active != active || proof.snapshot == nil {
		return nil, denied
	}
	active.session.mu.Lock()
	secret, runtime := active.session.secret, active.session.runtimeID
	issued := active.session.issued && active.session.genesis == "" && active.session.capacityNonce == ""
	observed := bytes.Clone(active.session.capacityObserved)
	sequence := active.session.capacitySequence
	active.session.mu.Unlock()
	defer clear(secret[:])
	if !issued || secret == [32]byte{} || sequence != proof.snapshot.sequence {
		return nil, denied
	}
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	sessionNonce := hex.EncodeToString(mac.Sum(nil))
	epoch, err := windowsRelayCapacityPinnedProcessEpoch(active)
	if err != nil {
		return nil, denied
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsValid() {
		return nil, denied
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, denied
	}
	defer lease.close()
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	identity, err := openWindowsRelayCapacityHostIdentity(control, command.Project, user.User.Sid)
	if err != nil {
		return nil, denied
	}
	policy, err := openWindowsRelayCapacityPolicyJournal(control, user.User.Sid)
	if err != nil {
		return nil, denied
	}
	defer clear(policy.key[:])
	journal, err := openWindowsRelayCapacityCommandJournal(control, identity, user.User.Sid)
	if err != nil {
		return nil, denied
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil || len(records) == 0 {
		return nil, denied
	}
	selected, err := readWindowsRelayCapacitySelectedPlan(control, user.User.Sid, command.RelayID, command.Generation)
	if err != nil {
		return nil, denied
	}
	var observation struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	selectedBudgets, budgetErr := json.Marshal(selected["brokerBudgets"])
	if json.Unmarshal(observed, &observation) != nil || observation.WireVersion != "3" ||
		budgetErr != nil || !bytes.Equal(observation.BrokerBudgets, selectedBudgets) ||
		!validWindowsRelayCapacityBrokerBudgets(observation.BrokerBudgets) {
		return nil, denied
	}
	confirmed, previous, previousRevision, ok := windowsRelayCapacityLivePredecessor(records,
		proof, epoch, policy, selected, runtime, sessionNonce, nil)
	if !ok {
		return nil, denied
	}
	old := confirmed["command"].(map[string]any)
	if !windowsRelayCapacityLiveFDescendsPolicy(owner.root, control, command.Project,
		command.RelayID, command.Generation, policy, previous, previousRevision,
		windowsRelayCapacityRecordString(old, "hostAuthorityHead"), proof.snapshot.f.digest) {
		return nil, denied
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	if phase != "POLICY_COMMITTED" && phase != "OPEN_INTENT" {
		return nil, denied
	}
	prior, ok := last["command"].(map[string]any)
	if !ok || windowsRelayCapacityRecordString(prior, "capacityRevision") !=
		strconv.FormatUint(previousRevision+1, 10) ||
		windowsRelayCapacityRecordString(prior, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(prior, "sessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(prior, "hostAuthorityHead") != proof.snapshot.f.digest ||
		windowsRelayCapacityRecordString(last, "observedServerRevision") != proof.snapshot.cRevision ||
		windowsRelayCapacityRecordString(last, "observedServerDigest") != proof.snapshot.cDigest ||
		!journal.policyMatches(prior) {
		return nil, denied
	}
	state, revision, err := policy.storageState()
	if err != nil || state != "READY" || revision != previousRevision+1 {
		return nil, denied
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
			proof.snapshot.matchesStoredCommand(old, proof.snapshot.cRevision, proof.snapshot.cDigest) &&
			windowsRelayCapacitySuccessorCurrentF(owner.root, control, command.Project,
				command.RelayID, command.Generation, proof.snapshot.f)
	}
	if !stillCurrent() {
		return nil, denied
	}
	if phase == "OPEN_INTENT" {
		if windowsRelayCapacityRecordString(prior, "commandRevision") !=
			strconv.FormatUint(previousRevision*2+2, 10) ||
			windowsRelayCapacityRecordString(prior, "desiredState") != "OPEN" {
			return nil, denied
		}
		return json.Marshal(map[string]string{"phase": "OPEN_INTENT_RELAY_CLOSED",
			"operationID": windowsRelayCapacityRecordString(prior, "operationID")})
	}
	if windowsRelayCapacityRecordString(prior, "commandRevision") !=
		strconv.FormatUint(previousRevision*2+1, 10) ||
		windowsRelayCapacityRecordString(prior, "desiredState") != "DRAIN" {
		return nil, denied
	}
	var operation [32]byte
	if _, err := rand.Read(operation[:]); err != nil || operation == [32]byte{} {
		return nil, denied
	}
	next := make(map[string]any, len(prior))
	for key, value := range prior {
		next[key] = value
	}
	next["desiredState"] = "OPEN"
	next["commandRevision"] = strconv.FormatUint(previousRevision*2+2, 10)
	next["operationID"] = hex.EncodeToString(operation[:])
	if !journal.policyMatches(next) || !stillCurrent() {
		return nil, denied
	}
	if _, err := journal.appendLocked(lease, "OPEN_INTENT", next,
		proof.snapshot.cRevision, proof.snapshot.cDigest, nil,
		func(nextPhase string, candidate map[string]any) bool {
			return nextPhase == "OPEN_INTENT" && windowsRelayCapacitySameCommand(candidate, next) && stillCurrent()
		}); err != nil {
		return nil, denied
	}
	return json.Marshal(map[string]string{"phase": "OPEN_INTENT_RELAY_CLOSED",
		"operationID": hex.EncodeToString(operation[:])})
}

// Reconcile only an exact signed same-process F advance. This derives the
// next command and policy from an already authorized Host F transition and
// the unchanged selected plan; it grants no operator permission or new limit.
// Every durable step rechecks fresh Server/Host evidence. Failure leaves Relay
// closed and retries the same journaled operation on a later observation.
func (owner *windowsRelayResidentOwner) runLiveAuthorityCapacityReconciler(
	active *windowsRelayPinnedCommunitySession) {
	if owner == nil || active == nil || active.session == nil || !active.plan.native {
		return
	}
	owner.capacityLiveAuthorityStage.Store(1)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-owner.life.Done():
			return
		case <-active.sessionEnded:
			return
		case <-ticker.C:
		}
		if owner.communityCurrent.Load() != active || !active.live() {
			return
		}
		snapshot := active.session.populatedSnapshot.Load()
		if snapshot == nil || snapshot.cCommand == nil ||
			windowsRelayCapacityRecordString(snapshot.cCommand, "runtimeInstanceID") != active.session.runtimeID ||
			windowsRelayCapacityRecordString(snapshot.cCommand, "hostAuthorityHead") == snapshot.f.digest {
			continue
		}
		owner.capacityLiveAuthorityStage.Store(2)
		base := windowsRelayCapacitySuccessorCommand{Project: active.plan.binding.Project,
			RelayID: active.plan.binding.RelayID, Generation: active.plan.binding.Generation,
			Mode: "live-authority"}
		eligible := func() bool {
			return owner.life.Err() == nil && owner.communityCurrent.Load() == active && active.live()
		}
		call, cancel := context.WithTimeout(owner.life, 20*time.Second)
		base.Action = "commit-successor-policy-native"
		owner.capacityLiveAuthorityStage.Store(3)
		_, commitErr := owner.commitLiveAuthorityCapacityPolicyNative(call, base, eligible)
		cancel()
		if commitErr != nil {
			owner.capacityLiveAuthorityStage.Store(4)
			continue
		}
		if !eligible() {
			return
		}
		call, cancel = context.WithTimeout(owner.life, 20*time.Second)
		base.Action = "begin-successor-open-native"
		owner.capacityLiveAuthorityStage.Store(5)
		_, openErr := owner.beginLiveAuthorityCapacityOpenNative(call, base, eligible)
		cancel()
		if openErr != nil {
			owner.capacityLiveAuthorityStage.Store(6)
			continue
		}
		owner.capacityLiveAuthorityStage.Store(7)
	}
}
