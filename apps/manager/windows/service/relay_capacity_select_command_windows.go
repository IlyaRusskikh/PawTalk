//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacitySelect = errors.New("Windows Relay capacity selection was rejected")

const windowsRelayCapacitySelectCommandLimit = 4608

type windowsRelayCapacitySelectCommand struct {
	Action  string          `json:"action"`
	Project string          `json:"project"`
	Plan    json.RawMessage `json:"plan"`
}

func parseWindowsRelayCapacitySelectCommand(raw string) (windowsRelayCapacitySelectCommand, bool) {
	var command windowsRelayCapacitySelectCommand
	if len(raw) == 0 || len(raw) > windowsRelayCapacitySelectCommandLimit ||
		rejectDuplicateJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &command) != nil ||
		command.Action != "select-capacity-plan-native" || !windowsRelayFloorProject.MatchString(command.Project) ||
		len(command.Plan) == 0 || len(command.Plan) > windowsRelayCapacitySelectedPlanLimit {
		return windowsRelayCapacitySelectCommand{}, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && string(canonical) == raw
}

// This action records only an operator choice. Every later P transition and
// Server launch must independently requalify F, S/C, the plan and the process.
func (owner *windowsRelayResidentOwner) selectCapacityPlan(ctx context.Context, raw string,
	authorizedOperator func() bool) ([]byte, error) {
	command, valid := parseWindowsRelayCapacitySelectCommand(raw)
	if !valid || owner == nil || ctx == nil || ctx.Err() != nil || owner.life.Err() != nil ||
		authorizedOperator == nil || !authorizedOperator() {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(2)
	var identity struct {
		RelayID    string `json:"relayID"`
		Generation string `json:"relayGeneration"`
	}
	if json.Unmarshal(command.Plan, &identity) != nil ||
		!windowsRelayCapacityRecordHex(identity.RelayID, false) ||
		!windowsRelayCapacityRecordHex(identity.Generation, false) {
		return nil, errWindowsRelayCapacitySelect
	}
	if _, err := decodeWindowsRelayCapacitySelectedPlan(command.Plan, identity.RelayID, identity.Generation); err != nil {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(3)
	active := owner.communityCurrent.Load()
	if active == nil || !active.plan.native || !active.live() ||
		active.plan.binding.Project != command.Project || active.plan.binding.RelayID != identity.RelayID ||
		active.plan.binding.Generation != identity.Generation {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(4)
	current, err := owner.inspectInstalledPlan(ctx)
	if err != nil || !windowsRelayCapacitySameNativePlan(active.plan, current) ||
		owner.communityCurrent.Load() != active || !active.live() {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(5)
	current.binding.RuntimeID = active.plan.binding.RuntimeID
	fresh, err := owner.awaitFreshPinnedCapacityObservationState(ctx, current.binding, true, "EMPTY")
	if err != nil || fresh.active != active || fresh.snapshot == nil {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(6)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsValid() {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(7)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacitySelect
	}
	defer lease.close()
	owner.capacitySelectStage.Store(8)
	if !authorizedOperator() || ctx.Err() != nil || owner.life.Err() != nil ||
		owner.communityCurrent.Load() != active || !active.live() ||
		active.session.capacitySnapshot.Load() != fresh.snapshot ||
		time.Since(fresh.snapshot.seenAt) < 0 || time.Since(fresh.snapshot.seenAt) > 5*time.Second {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(9)
	schema, _, phase, ok := readWindowsRelayCapacitySchemaScope(owner.root, user.User.Sid,
		active.plan.binding, active.session.runtimeID, windowsRelayInstalledArtifactDigest(current.imageSHA256))
	if !ok || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(10)
	dir, err := openWindowsRelayFloorDirectoryReadOnly(lease.control, windowsRelayFloorControlSecurity)
	if err != nil {
		return nil, errWindowsRelayCapacitySelect
	}
	floor, err := dir.readHostVerifiedSnapshot(owner.root)
	dir.close()
	if err != nil {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(11)
	view, err := qualifyWindowsRelayNativeFloorSnapshot(floor)
	if err != nil || view.floor.Project != command.Project ||
		view.floor.Authority.RelayID != identity.RelayID ||
		view.floor.Authority.Generation != identity.Generation ||
		view.floor.Authority.Pending != nil || view.floor.Authority.GenesisAvailable != nil ||
		view.floor.Authority.Quarantined != nil || view.floor.Authority.Reset != nil ||
		strconv.FormatUint(view.floor.Authority.Committed.Revision, 10) != fresh.snapshot.f.revision ||
		view.floor.Authority.Committed.Operation != fresh.snapshot.f.operation ||
		view.floor.Authority.Committed.Digest != fresh.snapshot.f.digest {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(12)
	policy, err := openOrInitializeWindowsRelaySelectedPolicyJournal(lease, schema, user.User.Sid)
	if err != nil {
		return nil, errWindowsRelayCapacitySelect
	}
	defer clear(policy.key[:])
	owner.capacitySelectStage.Store(13)
	if err := stageWindowsRelayCapacitySelectedPlan(lease, user.User.Sid, policy,
		command.Plan, identity.RelayID, identity.Generation); err != nil {
		return nil, errWindowsRelayCapacitySelect
	}
	owner.capacitySelectStage.Store(0)
	return json.Marshal(struct {
		Phase      string `json:"phase"`
		RelayID    string `json:"relayId"`
		Generation string `json:"generation"`
	}{"PLAN_STAGED_RELAY_CLOSED", identity.RelayID, identity.Generation})
}

// Selection is an explicit elevated first activation. It may create the
// protected empty policy store after SCHEMA_CONFIRMED; an incomplete prior
// creation is evidence and must never be replaced with a fresh key.
func openOrInitializeWindowsRelaySelectedPolicyJournal(lease *windowsRelayHostOperationLease,
	schema *windowsRelayCapacitySchemaJournal, owner *windows.SID) (*windowsRelayCapacityPolicyJournal, error) {
	if lease == nil || schema == nil || schema.identity == nil || owner == nil || !owner.IsValid() ||
		lease.control != schema.identity.control {
		return nil, errWindowsRelayCapacitySelect
	}
	if phase, _, err := schema.read(); err != nil || phase != "SCHEMA_CONFIRMED" {
		return nil, errWindowsRelayCapacitySelect
	}
	if journal, err := openWindowsRelayCapacityPolicyJournal(lease.control, owner); err == nil {
		return journal, nil
	}
	root, ok := windowsRelayCapacityProtectedRoot(lease.control, windowsRelayCapacityWitnessRoot)
	if !ok {
		return nil, errWindowsRelayCapacitySelect
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		return nil, errWindowsRelayCapacitySelect
	}
	return initializeWindowsRelayCapacityPolicyJournal(lease, schema.identity, schema, owner)
}
