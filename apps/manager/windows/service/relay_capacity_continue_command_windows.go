//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityContinue = errors.New("Windows Relay capacity continuation was rejected")

type windowsRelayCapacityContinueCommand struct {
	Action      string `json:"action"`
	Project     string `json:"project"`
	RelayID     string `json:"relayId"`
	Generation  string `json:"generation"`
	OperationID string `json:"operationID"`
}

func parseWindowsRelayCapacityContinueCommand(raw string) (windowsRelayCapacityContinueCommand, bool) {
	var command windowsRelayCapacityContinueCommand
	if len(raw) == 0 || len(raw) > windowsRelayOperatorCommandLimit ||
		rejectDuplicateJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &command) != nil ||
		command.Action != "continue-native" || !windowsRelayFloorProject.MatchString(command.Project) ||
		!windowsRelayLaunchHex(command.RelayID, 64) || !windowsRelayLaunchHex(command.Generation, 64) ||
		!windowsRelayLaunchHex(command.OperationID, 64) {
		return windowsRelayCapacityContinueCommand{}, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && string(canonical) == raw
}

func windowsRelayCapacitySameNativePlan(previous, current windowsRelayQualifiedInstalledPlan) bool {
	if !previous.native || !current.native {
		return false
	}
	previous.native, current.native = false, false
	return windowsRelayCapacitySameInstalledPlan(previous, current)
}

// Caller holds operation.lock. The signed ABSENT observation was acquired
// from the same pinned runtime after the administrator began this action.
func verifyWindowsRelayCapacityNativeReboundHeld(lease *windowsRelayHostOperationLease,
	root string, active *windowsRelayPinnedCommunitySession,
	snapshot *windowsRelayCapacitySignedSnapshot, policy *windowsRelayCapacityPolicySnapshot,
	prior windowsRelayCapacityOperatorIntent) bool {
	return verifyWindowsRelayCapacityNativeReboundHeldWithStage(lease, root, active, snapshot, policy, prior, nil)
}

func verifyWindowsRelayCapacityNativeReboundHeldWithStage(lease *windowsRelayHostOperationLease,
	root string, active *windowsRelayPinnedCommunitySession,
	snapshot *windowsRelayCapacitySignedSnapshot, policy *windowsRelayCapacityPolicySnapshot,
	prior windowsRelayCapacityOperatorIntent, stage func(uint32)) bool {
	mark := func(value uint32) {
		if stage != nil {
			stage(value)
		}
	}
	mark(1)
	if lease == nil || lease.file == 0 || active == nil || snapshot == nil ||
		active.session == nil || !active.plan.native || !active.live() ||
		snapshot.f.state != "ABSENT" || snapshot.f.revision != prior.Activation.FRevision ||
		snapshot.f.operation != prior.Activation.FOperation || snapshot.f.digest != prior.Activation.FDigest ||
		active.session.runtimeID == prior.Activation.RuntimeID ||
		active.session.capacitySnapshot.Load() != snapshot ||
		time.Since(snapshot.seenAt) < 0 || time.Since(snapshot.seenAt) > 5*time.Second {
		return false
	}
	mark(2)
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return false
	}
	defer dir.close()
	mark(3)
	floorSnapshot, err := dir.readHostVerifiedSnapshot(root)
	if err != nil {
		return false
	}
	mark(4)
	view, err := qualifyWindowsRelayNativeFloorSnapshot(floorSnapshot)
	if err != nil || view.floor.Project != prior.Activation.Project ||
		view.floor.Authority.RelayID != prior.Activation.RelayID ||
		view.floor.Authority.Generation != prior.Activation.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil ||
		strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) != snapshot.f.revision ||
		view.floor.Authority.Committed.Operation != snapshot.f.operation ||
		view.floor.Authority.Committed.Digest != snapshot.f.digest ||
		(view.floor.MinimumProtocol != 2 && view.floor.MinimumProtocol != 3) {
		return false
	}
	mark(5)
	if view.floor.MinimumProtocol == 3 {
		if policy == nil || active.session.policySnapshot.Load() != policy ||
			policy.f.revision != snapshot.f.revision || policy.f.operation != snapshot.f.operation ||
			policy.f.digest != snapshot.f.digest || time.Since(policy.seenAt) < 0 ||
			time.Since(policy.seenAt) > 5*time.Second {
			return false
		}
		mark(6)
		digest, err := readWindowsRelayCapacityDenyPolicyDigestHeld(lease,
			prior.Activation.Project, prior.Activation.RelayID, prior.Activation.Generation, snapshot.f)
		if err != nil || digest != policy.policyDigest {
			return false
		}
	} else if policy != nil {
		return false
	}
	mark(7)
	if !active.live() || active.session.capacitySnapshot.Load() != snapshot {
		return false
	}
	mark(8)
	return true
}

// Explicit elevated continuation only. This creates RUNTIME_REBOUND and the
// one-use first-intent high-water, then initializes Host identity and a virgin schema journal.
func (owner *windowsRelayResidentOwner) continueCapacityNative(ctx context.Context, raw string,
	authorizedOperator func() bool) ([]byte, error) {
	if owner == nil {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(1)
	command, valid := parseWindowsRelayCapacityContinueCommand(raw)
	if !valid || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil ||
		authorizedOperator == nil || !authorizedOperator() {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(2)
	active := owner.communityCurrent.Load()
	if active == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(3)
	current, err := owner.inspectInstalledPlan(ctx)
	if err != nil || !windowsRelayCapacitySameNativePlan(active.plan, current) ||
		owner.communityCurrent.Load() != active || !active.live() {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(4)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsValid() {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(5)
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	prior, err := readWindowsRelayCapacityOperatorIntent(control, user.User.Sid)
	if err != nil || prior.Activation.Project != command.Project || prior.Activation.RelayID != command.RelayID ||
		prior.Activation.Generation != command.Generation || prior.Activation.OperationID != command.OperationID ||
		prior.ServerArtifactSHA256 != windowsRelayInstalledArtifactDigest(current.imageSHA256) ||
		prior.Activation.RuntimeID == active.session.runtimeID {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(6)
	current.binding.RuntimeID = active.plan.binding.RuntimeID
	fresh, err := owner.awaitFreshPinnedCapacityObservation(ctx, current.binding, true)
	if err != nil || fresh.active != active || fresh.snapshot == nil {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(7)
	active.session.mu.Lock()
	if active.session.schemaInFlight || active.session.capacityNonce != "" ||
		active.session.capacitySnapshot.Load() != fresh.snapshot ||
		!active.session.issued || !active.live() {
		active.session.mu.Unlock()
		return nil, errWindowsRelayCapacityContinue
	}
	active.session.schemaInFlight = true // no further capacity challenge until Host write completes
	active.session.mu.Unlock()
	defer func() {
		active.session.mu.Lock()
		active.session.schemaInFlight = false
		active.session.mu.Unlock()
	}()
	owner.capacityContinueStage.Store(8)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityContinue
	}
	defer lease.close()
	owner.capacityContinueStage.Store(9)
	owner.capacityContinueProof.Store(0)
	requested := prior.Activation
	requested.RuntimeID = active.session.runtimeID
	verified := func(record windowsRelayCapacityRuntimeRebound) bool {
		return record.PreviousIntentDigest == prior.RecordDigest &&
			record.Activation.OperationID == command.OperationID &&
			record.Activation.RuntimeID == active.session.runtimeID &&
			owner.communityCurrent.Load() == active && ctx.Err() == nil && owner.life.Err() == nil &&
			windowsRelayCapacitySameNativePlan(active.plan, current) &&
			verifyWindowsRelayCapacityNativeReboundHeldWithStage(lease, owner.root, active,
				fresh.snapshot, fresh.policy, prior, owner.capacityContinueProof.Store)
	}
	permit, err := prepareWindowsRelayCapacityRuntimeReboundForOwner(lease, user.User.Sid, requested,
		windowsRelayInstalledArtifactDigest(current.imageSHA256),
		func(record windowsRelayCapacityRuntimeRebound) bool { return authorizedOperator() && verified(record) }, verified)
	if err != nil || permit == nil {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(10)
	identity, err := initializeWindowsRelayCapacityHostIdentity(lease, permit, user.User.Sid,
		func(activation windowsRelayCapacityFirstIntent) bool {
			return activation == permit.record.Activation && verified(permit.record)
		})
	if err != nil || identity == nil {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(11)
	journal, err := openWindowsRelayCapacitySchemaJournal(identity, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacityContinue
	}
	owner.capacityContinueStage.Store(12)
	phase, _, err := journal.read()
	if err != nil || phase != "VIRGIN" {
		return nil, errWindowsRelayCapacityContinue
	}
	return json.Marshal(struct {
		Phase             string `json:"phase"`
		SchemaPhase       string `json:"schemaPhase"`
		Project           string `json:"project"`
		RelayID           string `json:"relayId"`
		Generation        string `json:"generation"`
		OperationID       string `json:"operationID"`
		RuntimeInstanceID string `json:"runtimeInstanceID"`
		IntentDigest      string `json:"intentDigest"`
	}{"RUNTIME_REBOUND", "VIRGIN", command.Project, command.RelayID, command.Generation,
		command.OperationID, active.session.runtimeID, permit.record.RecordDigest})
}
