//go:build windows

package main

import (
	"context"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

// Continue the same authenticated ordinary Host session after resource claim.
// A second bootstrap session would consume a separate one-use authority and
// could disagree with the process-bound resource intent.
func runWindowsRelayCapacityManaged(ctx context.Context, runtime *protectedRuntime,
	lifecycle *relayLifecycleHTTP, session *relayWindowsOrdinaryAuthoritySession,
	launch *relayCapacityLaunchPlan, resources relayWindowsTransferredResources,
	stateBinding, root, room string) error {
	if ctx == nil || ctx.Err() != nil || runtime == nil || runtime.store == nil ||
		lifecycle == nil || !lifecycle.managed || session == nil || session.client == nil ||
		launch == nil || session.secret == [32]byte{} || session.genesis != "" ||
		!session.client.discovery.current() ||
		validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
		return errRelayCapacityLifecycle
	}
	store := runtime.store
	scope := relaypolicy.FriendCodeScope{RelayID: session.binding.RelayID,
		GenerationID: session.binding.Generation}
	host := &windowsRelayCapacityManagedHost{session: session, store: store}
	requirePaused := func(binding relayHostBinding) error {
		if binding != session.binding || !session.client.discovery.current() {
			return errRelayCapacityLifecycle
		}
		call, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		command, phase, err := session.pollCapacityCommand(call)
		if err != nil || (phase != "OPEN_INTENT" && phase != "OPEN_CONFIRMED") ||
			!host.currentCommand(command) {
			return errRelayCapacityLifecycle
		}
		return session.requireCapacityPaused(store, command)
	}
	ownerSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	checkpoint, err := openWindowsRelayCheckpoint(root, session.binding.RuntimeID,
		resources.checkpointPipe, resources.checkpointStage, ownerSID)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	checkpoint.reusable = true
	defer checkpoint.close()
	owner, err := windowsRelayCapacityOwnerFactory(store, session, launch, resources,
		stateBinding, root, room, requirePaused, checkpoint, lifecycle)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	qualify := func(checkCtx context.Context, command *relayCapacityCommand,
		proof *relayCapacityProofContent, f relayHostAuthorityHead) error {
		if checkCtx == nil || checkCtx.Err() != nil || !session.client.discovery.current() ||
			!f.valid() || !host.currentCommand(command) ||
			relayCapacityString(command.record, "hostAuthorityHead") != f.Digest ||
			validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
			return errRelayCapacityLifecycle
		}
		if proof != nil {
			if relayCapacityString(proof.record, "currentFHead") != f.Digest ||
				relayCapacityString(proof.record, "currentFOperation") != f.Operation {
				return errRelayCapacityLifecycle
			}
			fresh, err := session.readCapacityLaunchPlan(checkCtx)
			if err != nil || !launch.matchesHost(proof, fresh.plan) ||
				relayWindowsCapacityLaunchPlanDigest(fresh, session.binding) !=
					relayWindowsCapacityLaunchPlanDigest(launch, session.binding) {
				return errRelayCapacityLifecycle
			}
			budget, err := relayCapacityTypingBudgetFromPlan(fresh.plan, proof.limits)
			if err != nil {
				return errRelayCapacityLifecycle
			}
			proof.typing = &budget
		}
		return nil
	}
	driver, err := newRelayCapacityManagedDriver(host, lifecycle, runtime, scope,
		room, time.Now, qualify, owner)
	if err != nil {
		return errRelayCapacityLifecycle
	}
	driver.allowFirstBootstrap = true
	driver.allowSuccessorConfirmation = true
	driver.allowLiveAuthorityRefresh = true
	return driver.run(ctx, 2*time.Second)
}
