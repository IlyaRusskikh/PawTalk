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

var errWindowsRelayCapacityFirstPolicy = errors.New("Windows Relay first capacity policy is unavailable")

type windowsRelayCapacityFirstPolicyCommand struct {
	Action     string `json:"action"`
	Project    string `json:"project"`
	RelayID    string `json:"relayId"`
	Generation string `json:"generation"`
}

func parseWindowsRelayCapacityFirstPolicyCommand(raw string) (windowsRelayCapacityFirstPolicyCommand, bool) {
	var command windowsRelayCapacityFirstPolicyCommand
	if len(raw) == 0 || len(raw) > windowsRelayOperatorCommandLimit ||
		rejectDuplicateJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &command) != nil ||
		command.Action != "commit-first-policy-native" || !windowsRelayFloorProject.MatchString(command.Project) ||
		!windowsRelayLaunchHex(command.RelayID, 64) || !windowsRelayLaunchHex(command.Generation, 64) {
		return windowsRelayCapacityFirstPolicyCommand{}, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && string(canonical) == raw
}

func windowsRelayCapacityEmptyWitnessMatches(expected windowsRelayFreshPinnedObservation,
	current *windowsRelayCapacitySignedSnapshot, policy *windowsRelayCapacityPolicySnapshot) bool {
	return windowsRelayCapacityEmptyWitnessFailure(expected, current, policy) == 0
}

func windowsRelayCapacityEmptyWitnessFailure(expected windowsRelayFreshPinnedObservation,
	current *windowsRelayCapacitySignedSnapshot, policy *windowsRelayCapacityPolicySnapshot) uint32 {
	now := time.Now()
	if expected.snapshot == nil || current == nil {
		return 1
	}
	if current.sequence < expected.snapshot.sequence || current.seenAt.Before(expected.snapshot.seenAt) {
		return 2
	}
	if current.f != expected.snapshot.f || current.f.state != "EMPTY" {
		return 3
	}
	if now.Before(current.seenAt) || now.Sub(current.seenAt) > 5*time.Second {
		return 4
	}
	if expected.policy == nil {
		if policy != nil {
			return 5
		}
		return 0
	}
	// The managed Server refreshes its policy proof before each signed F
	// observation. Its next proof may arrive while the operator waits for the
	// Host lock, so the current proof can be newer than the last observation.
	// The exact F and policy digest must still match and both remain fresh.
	if policy == nil {
		return 6
	}
	// The policy capability proves the F head, not its EMPTY lifecycle state.
	// The signed capacity observation above proves EMPTY separately.
	if policy.f.revision != expected.policy.f.revision ||
		policy.f.operation != expected.policy.f.operation || policy.f.digest != expected.policy.f.digest ||
		policy.f.revision != current.f.revision || policy.f.operation != current.f.operation ||
		policy.f.digest != current.f.digest {
		return 7
	}
	if policy.policyDigest != expected.policy.policyDigest {
		return 8
	}
	if policy.seenAt.Before(expected.policy.seenAt) {
		return 9
	}
	if now.Before(policy.seenAt) || now.Sub(policy.seenAt) > 5*time.Second {
		return 10
	}
	return 0
}

// An elevated operator action has two durable phases. The first call writes
// DRAIN_INTENT and returns while the pinned Server drains asynchronously. A
// subsequent exact call observes its authenticated DRAINED receipt, commits
// A/P/M/H, and records POLICY_COMMITTED. Neither phase issues OPEN.
func (owner *windowsRelayResidentOwner) commitFirstCapacityPolicyNative(ctx context.Context,
	raw string, authorizedOperator func() bool) ([]byte, error) {
	command, valid := parseWindowsRelayCapacityFirstPolicyCommand(raw)
	if !valid || owner == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil ||
		authorizedOperator == nil || !authorizedOperator() {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(2)
	active := owner.communityCurrent.Load()
	if active == nil || active.session == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(3)
	current, err := owner.inspectInstalledPlanWithStage(ctx, func(stage uint32) {
		owner.capacityFirstPolicyStage.Store(300 + stage)
	})
	if err != nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(390)
	if !windowsRelayCapacitySameNativePlan(active.plan, current) ||
		owner.communityCurrent.Load() != active || !active.live() {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(4)
	current.binding.RuntimeID = active.plan.binding.RuntimeID
	// Never wait for Server IPC while the Host operation lock is held.
	fresh, err := owner.awaitFreshPinnedCapacityObservationState(ctx, current.binding, true, "EMPTY")
	if err != nil || fresh.active != active || fresh.snapshot == nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(5)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsValid() {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	defer lease.close()
	owner.capacityFirstPolicyStage.Store(6)
	if !authorizedOperator() || ctx.Err() != nil || owner.life.Err() != nil {
		owner.capacityFirstPolicyStage.Store(601)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	if owner.communityCurrent.Load() != active || !active.live() {
		owner.capacityFirstPolicyStage.Store(602)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	// Expose only a bounded reason code; never publish the protected proof.
	if reason := windowsRelayCapacityEmptyWitnessFailure(fresh, active.session.capacitySnapshot.Load(),
		active.session.policySnapshot.Load()); reason != 0 {
		owner.capacityFirstPolicyStage.Store(610 + reason)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(7)
	runtime := active.session.runtimeID
	artifact := windowsRelayInstalledArtifactDigest(current.imageSHA256)
	schema, _, schemaPhase, ok := readWindowsRelayCapacitySchemaScope(owner.root, user.User.Sid,
		active.plan.binding, runtime, artifact)
	if !ok || schemaPhase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(8)
	identity, err := openWindowsRelayCapacityHostIdentity(lease.control, command.Project, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(9)
	selected, err := readWindowsRelayCapacitySelectedPlan(lease.control, user.User.Sid,
		command.RelayID, command.Generation)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	// Resource delivery precedes the first P. The Server must have used those
	// scoped handles to pin exactly the selected physical broker budgets, and
	// reported them in a newly authenticated v3 observation while still closed.
	active.session.mu.Lock()
	observedRaw := bytes.Clone(active.session.capacityObserved)
	observedSequence := active.session.capacitySequence
	active.session.mu.Unlock()
	var observed struct {
		WireVersion   string          `json:"wireVersion"`
		BrokerBudgets json.RawMessage `json:"brokerBudgets"`
	}
	selectedBudgets, budgetErr := json.Marshal(selected["brokerBudgets"])
	if observedSequence != fresh.snapshot.sequence ||
		json.Unmarshal(observedRaw, &observed) != nil || observed.WireVersion != "3" ||
		budgetErr != nil || !bytes.Equal(observed.BrokerBudgets, selectedBudgets) ||
		!validWindowsRelayCapacityBrokerBudgets(observed.BrokerBudgets) {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(10)
	active.session.mu.Lock()
	resourceSecret := active.session.secret
	resourceRuntime := active.session.runtimeID
	active.session.mu.Unlock()
	defer clear(resourceSecret[:])
	if resourceSecret == [32]byte{} || active.process == nil || active.process.serverPID == 0 {
		owner.capacityFirstPolicyStage.Store(1001)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	resourceMAC := hmac.New(sha256.New, resourceSecret[:])
	_, _ = resourceMAC.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = resourceMAC.Write([]byte(resourceRuntime))
	resourceSessionNonce := hex.EncodeToString(resourceMAC.Sum(nil))
	resourcePlan := map[string]any{"schemaVersion": "2", "binding": map[string]any{
		"relayID": command.RelayID, "relayGeneration": command.Generation,
		"runtimeInstanceID": resourceRuntime, "sessionNonce": resourceSessionNonce},
		"limits": selected["limits"], "operatorPlan": selected["operatorPlan"],
		"brokerBudgets": selected["brokerBudgets"]}
	resourcePlanDigest, digestErr := windowsRelayResourcesPlanDigest(resourcePlan)
	if digestErr != nil {
		owner.capacityFirstPolicyStage.Store(1002)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	// The one-use resource claim was pinned before broker bootstrap advanced F.
	// Its original head must match the confirmed schema epoch; the protected
	// Host chain below proves that this head leads to the current signed F.
	confirmedPhase, confirmedSchema, schemaErr := schema.read()
	if schemaErr != nil || confirmedPhase != "SCHEMA_CONFIRMED" || confirmedSchema == nil ||
		confirmedSchema.Project != command.Project || confirmedSchema.RelayID != command.RelayID ||
		confirmedSchema.Generation != command.Generation || confirmedSchema.Runtime != resourceRuntime {
		owner.capacityFirstPolicyStage.Store(1003)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	resourceF := windowsRelaySchemaObservation{state: "EMPTY", revision: confirmedSchema.FRevision,
		operation: confirmedSchema.FOperation, digest: confirmedSchema.FDigest}
	originRevision, originOK := windowsRelayCapacityRecordDecimal(resourceF.revision, true)
	currentRevision, currentOK := windowsRelayCapacityRecordDecimal(fresh.snapshot.f.revision, true)
	if !originOK || !currentOK || currentRevision != originRevision+1 ||
		fresh.snapshot.f.operation == resourceF.operation || fresh.snapshot.f.digest == resourceF.digest {
		owner.capacityFirstPolicyStage.Store(1004)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	// This code reports which protected claim field failed without exposing its value.
	if reason := windowsRelayResourcesClaimFailure(lease, user.User.Sid,
		resourceRuntime, active.plan.binding, active.plan.stateBinding,
		resourceSessionNonce, resourcePlanDigest, resourceF, active.process.serverPID); reason != 0 {
		owner.capacityFirstPolicyStage.Store(1100 + reason)
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(11)
	policy, err := openWindowsRelayCapacityPolicyJournal(lease.control, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	defer clear(policy.key[:])
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	floor, floorErr := dir.readHostVerifiedSnapshot(owner.root)
	dir.close()
	view, viewErr := qualifyWindowsRelayNativeFloorSnapshot(floor)
	ancestor, ancestorErr := windowsRelayCapacityProveFloorAncestor(floor,
		command.Project, command.RelayID, command.Generation, map[string]any{
			"anchorFRevision": resourceF.revision, "anchorFOperation": resourceF.operation,
			"anchorFHead": resourceF.digest})
	if floorErr != nil || viewErr != nil || view.floor.Project != command.Project ||
		ancestorErr != nil || ancestor.Authority.Committed.Revision != currentRevision ||
		ancestor.Authority.Committed.Operation != fresh.snapshot.f.operation ||
		ancestor.Authority.Committed.Digest != fresh.snapshot.f.digest ||
		view.floor.Authority.RelayID != command.RelayID ||
		view.floor.Authority.Generation != command.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil ||
		strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) != fresh.snapshot.f.revision ||
		view.floor.Authority.Committed.Operation != fresh.snapshot.f.operation ||
		view.floor.Authority.Committed.Digest != fresh.snapshot.f.digest ||
		view.floor.MinimumProtocol < 2 {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(12)
	journal, err := openWindowsRelayCapacityCommandJournal(lease.control, identity, user.User.Sid)
	if err != nil {
		state, _, stateErr := policy.storageState()
		if stateErr != nil || state != "EMPTY" {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
		journal, err = initializeWindowsRelayCapacityCommandJournal(lease, identity, schema, policy, user.User.Sid)
		if err != nil {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
	}
	defer clear(journal.key[:])
	records, err := journal.readLocked()
	if err != nil {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(13)
	active.session.mu.Lock()
	secret := active.session.secret
	issued := active.session.issued && active.session.genesis == ""
	active.session.mu.Unlock()
	defer clear(secret[:])
	if !issued || secret == [32]byte{} {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	owner.capacityFirstPolicyStage.Store(14)
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(windowsRelayCapacityPlanSessionDomain))
	_, _ = mac.Write([]byte(runtime))
	sessionNonce := hex.EncodeToString(mac.Sum(nil))
	stillCurrent := func() bool {
		active.session.mu.Lock()
		matched := active.session.issued && active.session.genesis == "" &&
			active.session.runtimeID == runtime && active.session.secret == secret
		active.session.mu.Unlock()
		return matched && owner.communityCurrent.Load() == active && active.live() &&
			ctx.Err() == nil && owner.life.Err() == nil &&
			windowsRelaySameSignedCapacityObservation(active.session, observedSequence, observedRaw) &&
			windowsRelayCapacityEmptyWitnessMatches(fresh, active.session.capacitySnapshot.Load(),
				active.session.policySnapshot.Load())
	}
	var planned map[string]any
	if len(records) == 0 {
		owner.capacityFirstPolicyStage.Store(15)
		var operation [32]byte
		if _, err := rand.Read(operation[:]); err != nil || operation == [32]byte{} {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
		operationID := hex.EncodeToString(operation[:])
		proposed, err := windowsRelayCapacityMakePolicy(identity.record, command.RelayID,
			command.Generation, fresh.snapshot.f.digest, "1", windowsRelayCapacityZeroDigest,
			operationID, selected["limits"].(map[string]any), selected["operatorPlan"].(map[string]any), policy.key)
		if err != nil {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
		planned = map[string]any{"wireVersion": "1", "commandRevision": "1", "operationID": operationID,
			"desiredState": "DRAIN", "hostAuthorityID": identity.record.HostAuthorityID,
			"authorityEpoch": identity.record.AuthorityEpoch, "hostAuthorityHead": fresh.snapshot.f.digest,
			"relayID": command.RelayID, "relayGeneration": command.Generation, "capacityRevision": "1",
			"policyDigest": proposed["policyDigest"], "runtimeInstanceID": runtime, "sessionNonce": sessionNonce}
		if !stillCurrent() || !windowsRelayCapacityCommandCurrentF(owner.root, lease.control, command.Project, planned) {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
		owner.capacityFirstPolicyStage.Store(16)
		_, err = journal.appendLocked(lease, "DRAIN_INTENT", planned, "0", windowsRelayCapacityZeroDigest,
			func(_ map[string]any, revision, digest string) bool {
				return revision == "0" && digest == windowsRelayCapacityZeroDigest && stillCurrent()
			}, func(phase string, candidate map[string]any) bool {
				return phase == "DRAIN_INTENT" && windowsRelayCapacitySameCommand(candidate, planned) &&
					stillCurrent() && windowsRelayCapacityCommandCurrentF(owner.root, lease.control, command.Project, planned)
			})
		if err != nil {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
		owner.capacityFirstPolicyStage.Store(17)
		return json.Marshal(map[string]string{"phase": "WAIT_DRAINED", "operationID": operationID})
	}
	last := records[len(records)-1]
	phase := windowsRelayCapacityRecordString(last, "phase")
	var okCommand bool
	planned, okCommand = last["command"].(map[string]any)
	if !okCommand || (phase != "DRAIN_INTENT" && phase != "DRAINED" && phase != "POLICY_COMMITTED") ||
		windowsRelayCapacityRecordString(planned, "desiredState") != "DRAIN" ||
		windowsRelayCapacityRecordString(planned, "relayID") != command.RelayID ||
		windowsRelayCapacityRecordString(planned, "relayGeneration") != command.Generation ||
		windowsRelayCapacityRecordString(planned, "hostAuthorityID") != identity.record.HostAuthorityID ||
		windowsRelayCapacityRecordString(planned, "authorityEpoch") != identity.record.AuthorityEpoch ||
		windowsRelayCapacityRecordString(planned, "hostAuthorityHead") != fresh.snapshot.f.digest ||
		windowsRelayCapacityRecordString(planned, "runtimeInstanceID") != runtime ||
		windowsRelayCapacityRecordString(planned, "sessionNonce") != sessionNonce ||
		windowsRelayCapacityRecordString(planned, "capacityRevision") != "1" {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	if phase == "DRAIN_INTENT" {
		// The first command frame can be durable before its independent
		// one-use witness is consumed. Complete only that exact append so the
		// Server poll can see it after a crash.
		marker := filepath.Join(schema.root, windowsRelayCapacityCommandVirgin)
		if _, markerErr := os.Lstat(marker); markerErr == nil {
			_, err = journal.appendLocked(lease, "DRAIN_INTENT", planned, "0", windowsRelayCapacityZeroDigest,
				func(_ map[string]any, revision, digest string) bool {
					return revision == "0" && digest == windowsRelayCapacityZeroDigest && stillCurrent()
				}, func(next string, candidate map[string]any) bool {
					return next == "DRAIN_INTENT" && windowsRelayCapacitySameCommand(candidate, planned) &&
						stillCurrent() && windowsRelayCapacityCommandCurrentF(owner.root, lease.control, command.Project, planned)
				})
			if err != nil {
				return nil, errWindowsRelayCapacityFirstPolicy
			}
		} else if !errors.Is(markerErr, os.ErrNotExist) {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
		return json.Marshal(map[string]string{"phase": "WAIT_DRAINED",
			"operationID": windowsRelayCapacityRecordString(planned, "operationID")})
	}
	operationID := windowsRelayCapacityRecordString(planned, "operationID")
	policyDigest, err := policy.commitSelectedFirstPolicyAfterDrainedLocked(lease, identity, schema,
		command.RelayID, command.Generation, fresh.snapshot.f.revision, fresh.snapshot.f.operation,
		fresh.snapshot.f.digest, operationID, selected["limits"].(map[string]any),
		selected["operatorPlan"].(map[string]any),
		func(revision, operation, digest string) bool {
			return revision == fresh.snapshot.f.revision && operation == fresh.snapshot.f.operation &&
				digest == fresh.snapshot.f.digest && stillCurrent() &&
				windowsRelayCapacityCommandCurrentF(owner.root, lease.control, command.Project, planned)
		}, func(digest string) bool {
			return digest == windowsRelayCapacityRecordString(planned, "policyDigest") &&
				(phase == "DRAINED" || phase == "POLICY_COMMITTED") && stillCurrent()
		})
	if err != nil || policyDigest != windowsRelayCapacityRecordString(planned, "policyDigest") {
		return nil, errWindowsRelayCapacityFirstPolicy
	}
	if phase == "DRAINED" {
		_, err = journal.appendLocked(lease, "POLICY_COMMITTED", planned,
			windowsRelayCapacityRecordString(last, "observedServerRevision"),
			windowsRelayCapacityRecordString(last, "observedServerDigest"), nil,
			func(next string, candidate map[string]any) bool {
				return next == "POLICY_COMMITTED" && windowsRelayCapacitySameCommand(candidate, planned) &&
					stillCurrent() && windowsRelayCapacityCommandCurrentF(owner.root, lease.control, command.Project, planned)
			})
		if err != nil {
			return nil, errWindowsRelayCapacityFirstPolicy
		}
	}
	return json.Marshal(map[string]string{"phase": "POLICY_COMMITTED_RELAY_CLOSED",
		"operationID": operationID, "policyDigest": policyDigest})
}
