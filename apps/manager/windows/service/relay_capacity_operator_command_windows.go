//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityOperatorCommand = errors.New("Windows Relay capacity preparation was rejected")

type windowsRelayCapacityOperatorCommand struct {
	Action     string `json:"action"`
	Project    string `json:"project"`
	RelayID    string `json:"relayId"`
	Generation string `json:"generation"`
}

type windowsRelayCapacityOperatorResult struct {
	Phase                string `json:"phase"`
	Project              string `json:"project"`
	RelayID              string `json:"relayId"`
	Generation           string `json:"generation"`
	RuntimeInstanceID    string `json:"runtimeInstanceID"`
	ServerArtifactSHA256 string `json:"serverArtifactSHA256"`
	OperationID          string `json:"operationID"`
	IntentDigest         string `json:"intentDigest"`
}

// The ordinary Server may publish another authenticated observation while the
// Host flushes the operator intent. Pointer identity would reject an unchanged
// F after that normal refresh. Accept only the same exact signed F from this
// session with a nondecreasing observation sequence and a fresh policy proof.
func windowsRelayCapacityCurrentWitnessMatches(expected windowsRelayFreshPinnedObservation,
	current *windowsRelayCapacitySignedSnapshot, policy *windowsRelayCapacityPolicySnapshot, now time.Time) bool {
	if expected.snapshot == nil || current == nil || current.sequence < expected.snapshot.sequence ||
		current.seenAt.Before(expected.snapshot.seenAt) || current.f != expected.snapshot.f ||
		current.f.state != "ABSENT" || now.Before(current.seenAt) || now.Sub(current.seenAt) > 5*time.Second {
		return false
	}
	if expected.policy == nil {
		return policy == nil
	}
	return policy != nil && policy.f == expected.policy.f &&
		policy.f.revision == current.f.revision &&
		policy.f.operation == current.f.operation && policy.f.digest == current.f.digest &&
		policy.policyDigest == expected.policy.policyDigest &&
		!policy.seenAt.Before(expected.policy.seenAt) && !policy.seenAt.After(current.seenAt) &&
		!now.Before(policy.seenAt) && now.Sub(policy.seenAt) <= 5*time.Second
}

// Reuse a durable intent only for a new explicit operator action against the
// same pinned runtime, artifact and F. A lost pipe reply must not mint a second
// operation. A malformed retained record or later cutover evidence stays closed.
func selectWindowsRelayCapacityOperatorActivation(control string, owner *windows.SID,
	requested windowsRelayCapacityFirstIntent, artifact string) (windowsRelayCapacityFirstIntent, error) {
	if owner == nil || !owner.IsValid() || !windowsRelayLaunchHex(artifact, 64) ||
		!windowsRelayCapacityOperatorFreshArtifacts(control) {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityOperatorCommand
	}
	path := filepath.Join(control, windowsRelayCapacityOperatorIntentFile)
	if _, err := os.Lstat(path); err == nil {
		stored, err := readWindowsRelayCapacityOperatorIntent(control, owner)
		if err != nil || stored.ServerArtifactSHA256 != artifact {
			return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityOperatorCommand
		}
		requested.OperationID = stored.Activation.OperationID
		canonical, valid := windowsRelayCapacityCanonicalActivation(requested)
		if !valid || canonical != stored.Activation {
			return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityOperatorCommand
		}
		return stored.Activation, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityOperatorCommand
	}
	var operation [32]byte
	if _, err := rand.Read(operation[:]); err != nil || operation == [32]byte{} {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityOperatorCommand
	}
	requested.OperationID = hex.EncodeToString(operation[:])
	activation, valid := windowsRelayCapacityCanonicalActivation(requested)
	if !valid {
		return windowsRelayCapacityFirstIntent{}, errWindowsRelayCapacityOperatorCommand
	}
	return activation, nil
}

func parseWindowsRelayCapacityOperatorCommand(raw string) (windowsRelayCapacityOperatorCommand, bool) {
	var command windowsRelayCapacityOperatorCommand
	if len(raw) == 0 || len(raw) > windowsRelayOperatorCommandLimit ||
		rejectDuplicateJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &command) != nil ||
		command.Action != "prepare-native" || !windowsRelayFloorProject.MatchString(command.Project) ||
		!windowsRelayLaunchHex(command.RelayID, 64) || !windowsRelayLaunchHex(command.Generation, 64) {
		return windowsRelayCapacityOperatorCommand{}, false
	}
	canonical, err := json.Marshal(command)
	return command, err == nil && string(canonical) == raw
}

func windowsRelayCapacitySameInstalledPlan(previous, current windowsRelayQualifiedInstalledPlan) bool {
	return !previous.native && !current.native && previous.root == current.root &&
		previous.binding.Project == current.binding.Project &&
		previous.binding.RelayID == current.binding.RelayID &&
		previous.binding.Generation == current.binding.Generation &&
		previous.serverImage == current.serverImage && previous.workDir == current.workDir &&
		previous.dataDir == current.dataDir && previous.imageSHA256 == current.imageSHA256 &&
		previous.liveKitSHA256 == current.liveKitSHA256 &&
		previous.archiveSHA256 == current.archiveSHA256 &&
		previous.stateBinding == current.stateBinding && previous.genesis == current.genesis
}

func (owner *windowsRelayResidentOwner) legacyCapacityReady(active *windowsRelayPinnedCommunitySession) (windowsRelayCapacityReadyIntent, bool) {
	if !windowsRelayCapacityCutoverLifecycleReady || owner == nil || active == nil || owner.life.Err() != nil || owner.communityCurrent.Load() != active ||
		!active.live() || active.plan.native {
		return windowsRelayCapacityReadyIntent{}, false
	}
	proof := active.operatorProof.Load()
	if proof == nil || !windowsRelayCapacitySameInstalledPlan(active.plan, proof.plan) {
		return windowsRelayCapacityReadyIntent{}, false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsValid() {
		return windowsRelayCapacityReadyIntent{}, false
	}
	control := filepath.Join(owner.root, "var", "lib", "pawtalk-manager")
	if !windowsRelayCapacityOperatorFreshArtifacts(control) {
		return windowsRelayCapacityReadyIntent{}, false
	}
	record, err := readWindowsRelayCapacityOperatorIntent(control, user.User.Sid)
	if err != nil || record.RecordDigest != proof.intentDigest ||
		record.ServerArtifactSHA256 != windowsRelayInstalledArtifactDigest(proof.plan.imageSHA256) ||
		record.Activation.Project != active.plan.binding.Project ||
		record.Activation.RelayID != active.plan.binding.RelayID ||
		record.Activation.Generation != active.plan.binding.Generation ||
		record.Activation.RuntimeID != active.session.runtimeID ||
		record.Activation.OperationID != proof.operationID ||
		record.Activation.FRevision != proof.f.revision ||
		record.Activation.FOperation != proof.f.operation || record.Activation.FDigest != proof.f.digest {
		return windowsRelayCapacityReadyIntent{}, false
	}
	return windowsRelayCapacityReadyIntent{digest: record.RecordDigest, operationID: record.Activation.OperationID}, true
}

// Called only by the authenticated elevated recovery pipe. This persists an
// operator request, not a cutover permit or authority to open Relay.
func (owner *windowsRelayResidentOwner) prepareCapacityNative(ctx context.Context,
	raw string, authorizedOperator func() bool) ([]byte, error) {
	command, valid := parseWindowsRelayCapacityOperatorCommand(raw)
	if !valid || owner == nil || ctx == nil || ctx.Err() != nil ||
		authorizedOperator == nil || !authorizedOperator() || owner.life.Err() != nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	active := owner.communityCurrent.Load()
	if active == nil || active.plan.native || active.plan.genesis != "" || !active.live() ||
		active.plan.binding.Project != command.Project ||
		active.plan.binding.RelayID != command.RelayID ||
		active.plan.binding.Generation != command.Generation {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	// Requalify the installed artifact and the current Host floor after the
	// operator action. The original launch plan's F hash may legitimately be
	// old after membership changes; no admin-supplied hash is accepted.
	owner.capacityPrepareStage.Store(10)
	current, err := owner.inspectInstalledPlan(ctx)
	if err != nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	owner.capacityPrepareStage.Store(11)
	if !windowsRelayCapacitySameInstalledPlan(active.plan, current) {
		if active.plan.stateBinding != current.stateBinding || active.plan.floorSHA256 != current.floorSHA256 {
			owner.capacityPrepareStage.Store(13)
		} else if active.plan.genesis != current.genesis {
			owner.capacityPrepareStage.Store(14)
		}
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	owner.capacityPrepareStage.Store(12)
	if owner.communityCurrent.Load() != active || !active.live() {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	// The retained intent itself forces the next SCM start through the
	// Community-only bridge. Verify the exact selected artifact is qualified
	// before writing that irreversible evidence.
	owner.capacityPrepareStage.Store(2)
	if python(ctx, windowsManagerBootstrapScript(), "--root", owner.root,
		"check-windows-community-bridge-candidate").Run() != nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	current.binding.RuntimeID = active.plan.binding.RuntimeID
	owner.capacityPrepareStage.Store(3)
	fresh, err := owner.awaitFreshLegacyCapacityObservation(ctx, current.binding)
	if err != nil || fresh.active != active || fresh.snapshot == nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	owner.capacityPrepareStage.Store(4)
	requested := windowsRelayCapacityFirstIntent{SchemaVersion: "1", Project: command.Project,
		RelayID: command.RelayID, Generation: command.Generation, RuntimeID: active.session.runtimeID,
		FRevision: fresh.snapshot.f.revision, FOperation: fresh.snapshot.f.operation,
		FDigest: fresh.snapshot.f.digest}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !user.User.Sid.IsValid() {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	owner.capacityPrepareStage.Store(5)
	lease, err := acquireWindowsRelayHostOperationLock(ctx, owner.root)
	if err != nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	defer lease.close()
	activation, err := selectWindowsRelayCapacityOperatorActivation(lease.control, user.User.Sid, requested,
		windowsRelayInstalledArtifactDigest(current.imageSHA256))
	if err != nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	policyDigest := ""
	if fresh.policy != nil {
		policyDigest = fresh.policy.policyDigest
	}
	verifiedLive := func(requested windowsRelayCapacityFirstIntent, artifact string) bool {
		owner.capacityPrepareStage.Store(7)
		if requested.Project != command.Project || requested.RelayID != command.RelayID ||
			requested.Generation != command.Generation || requested.RuntimeID != active.session.runtimeID ||
			requested.FRevision != fresh.snapshot.f.revision ||
			requested.FOperation != fresh.snapshot.f.operation || requested.FDigest != fresh.snapshot.f.digest ||
			artifact != windowsRelayInstalledArtifactDigest(current.imageSHA256) ||
			ctx.Err() != nil || owner.life.Err() != nil || owner.communityCurrent.Load() != active ||
			!active.live() {
			return false
		}
		witness := active.session.capacityWitness.Load()
		if witness == nil || !windowsRelayCapacityCurrentWitnessMatches(fresh,
			witness.snapshot, witness.policy, time.Now()) {
			owner.capacityPrepareStage.Store(50)
			return false
		}
		owner.capacityPrepareStage.Store(8)
		if verifyWindowsRelayCapacityLegacyFloorHeldWithStage(lease, owner.root, current, fresh.snapshot.f,
			policyDigest, owner.capacityPrepareStage.Store) != nil {
			return false
		}
		owner.capacityPrepareStage.Store(9)
		return true
	}
	// Legacy Manager never created the native F writer lock. Establish it only
	// during this explicit, still-virgin operator preparation. Quiesce and all
	// recovery paths continue to require the existing verified lock.
	owner.capacityPrepareStage.Store(31)
	if !authorizedOperator() || !verifiedLive(activation, windowsRelayInstalledArtifactDigest(current.imageSHA256)) {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	owner.capacityPrepareStage.Store(31)
	writer, err := openWindowsRelayFloorDirectoryWithStage(lease.control,
		windowsRelayFloorControlSecurity, owner.capacityPrepareStage.Store)
	if err != nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	writer.close()
	owner.capacityPrepareStage.Store(6)
	permit, err := prepareWindowsRelayCapacityOperatorIntentForOwner(lease, user.User.Sid, activation,
		windowsRelayInstalledArtifactDigest(current.imageSHA256),
		func(windowsRelayCapacityFirstIntent) bool { return authorizedOperator() }, verifiedLive,
		owner.capacityPrepareStage.Store)
	if err != nil || permit == nil {
		return nil, errWindowsRelayCapacityOperatorCommand
	}
	active.operatorProof.Store(&windowsRelayCapacityOperatorProof{plan: current,
		intentDigest: permit.record.RecordDigest, operationID: activation.OperationID,
		f: fresh.snapshot.f, policyDigest: policyDigest})
	result := windowsRelayCapacityOperatorResult{Phase: "OPERATOR_REQUESTED", Project: command.Project,
		RelayID: command.RelayID, Generation: command.Generation, RuntimeInstanceID: active.session.runtimeID,
		ServerArtifactSHA256: windowsRelayInstalledArtifactDigest(current.imageSHA256),
		OperationID:          activation.OperationID, IntentDigest: permit.record.RecordDigest}
	return json.Marshal(result)
}
