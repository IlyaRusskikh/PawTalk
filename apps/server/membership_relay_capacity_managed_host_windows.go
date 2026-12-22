//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"
)

// The common managed lifecycle consumes only commands from the exact
// authenticated Host session used for the selected launch plan. The Host's
// command descriptor is never a substitute for its fresh capacity proof.
type windowsRelayCapacityManagedHost struct {
	session *relayWindowsOrdinaryAuthoritySession
	store   *membershipStore
}

func relayWindowsCapacityCommandBound(command *relayCapacityCommand, binding relayHostBinding,
	runtime, sessionNonce string) bool {
	return command != nil && binding.valid() && relayCapacityHex(runtime, false) &&
		relayCapacityHex(sessionNonce, false) &&
		relayCapacityString(command.record, "runtimeInstanceID") == runtime &&
		relayCapacityString(command.record, "sessionNonce") == sessionNonce &&
		relayCapacityString(command.record, "relayID") == binding.RelayID &&
		relayCapacityString(command.record, "relayGeneration") == binding.Generation
}

func (host *windowsRelayCapacityManagedHost) currentCommand(command *relayCapacityCommand) bool {
	if host == nil || host.session == nil || host.session.client == nil || command == nil ||
		host.session.secret == [32]byte{} || !host.session.client.discovery.current() {
		return false
	}
	runtime := host.session.client.discovery.runtimeID
	return relayWindowsCapacityCommandBound(command, host.session.binding, runtime,
		relayWindowsCapacityPlanSessionNonce(host.session.secret, runtime))
}

func (host *windowsRelayCapacityManagedHost) poll(ctx context.Context) (*relayCapacityCommand, error) {
	if host == nil || host.session == nil || host.store == nil || ctx == nil || ctx.Err() != nil {
		return nil, errRelayCapacityLifecycle
	}
	// The operator's DRAIN/OPEN path requires a fresh, matching F/policy pair
	// after its request. Refresh the protected policy proof before publishing
	// the signed S/C and broker-budget observation in the managed driver.
	if err := host.session.verifyOrdinaryDenyPolicy(ctx, host.store); err != nil {
		if errors.Is(err, errRelayWindowsCapacityBusy) {
			return nil, fmt.Errorf("HOST_POLICY_BUSY: %w", errRelayCapacityHostRefreshPending)
		}
		return nil, fmt.Errorf("HOST_POLICY: %w", errRelayCapacityHostRefreshPending)
	}
	if err := host.session.observeCapacity(ctx, host.store); err != nil {
		if errors.Is(err, errRelayWindowsCapacityBusy) {
			// A Host write in progress cannot be treated as an idle lease.
			return nil, fmt.Errorf("HOST_OBSERVE_BUSY: %w", errRelayCapacityHostRefreshPending)
		}
		return nil, fmt.Errorf("HOST_OBSERVE: %w", errRelayCapacityHostRefreshPending)
	}
	command, phase, err := host.session.pollCapacityCommand(ctx)
	if err != nil {
		return nil, fmt.Errorf("HOST_COMMAND: %w", errRelayCapacityLifecycle)
	}
	if phase == "IDLE" && command == nil {
		return nil, nil
	}
	if !host.currentCommand(command) {
		return nil, fmt.Errorf("HOST_BINDING: %w", errRelayCapacityLifecycle)
	}
	if phase == "POLICY_COMMITTED" {
		// The Host has durably advanced beyond DRAINED, but has not issued
		// OPEN_INTENT. The common driver must stay closed and keep polling;
		// re-acknowledging DRAINED is invalid in this phase.
		return nil, nil
	}
	return command, nil
}

func (host *windowsRelayCapacityManagedHost) getCapacity(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, priorProjection []byte, clock func() time.Time) (*relayCapacityProofContent, error) {
	if !host.currentCommand(command) || host.store == nil || ctx == nil || ctx.Err() != nil {
		return nil, errRelayCapacityLifecycle
	}
	if relayWindowsCapacityConfirmableOpen(command) {
		local, err := host.store.readRelayCapacityProjection(ctx)
		if err != nil {
			return nil, errRelayCapacityLifecycle
		}
		// OPEN_INTENT precedes the new S/C commit. Confirmation is valid only
		// after this exact command has become the local durable head.
		if local.revision == command.revision {
			if local.digest != command.digest || !bytes.Equal(local.projection, priorProjection) ||
				host.session.confirmCapacityOpen(ctx, host.store, command) != nil {
				return nil, errRelayCapacityFirstConfirmationPending
			}
		}
	}
	return host.session.getCapacityProof(ctx, host.store, command, localF, priorProjection, clock)
}

func (host *windowsRelayCapacityManagedHost) bootstrapCapacity(ctx context.Context, command *relayCapacityCommand,
	localF relayHostAuthorityHead, clock func() time.Time) (*relayCapacityProofContent, error) {
	if !host.currentCommand(command) || host.store == nil || ctx == nil || ctx.Err() != nil ||
		relayCapacityString(command.record, "capacityRevision") != "1" ||
		relayCapacityString(command.record, "desiredState") != "OPEN" {
		return nil, errRelayCapacityLifecycle
	}
	return host.session.getCapacityProof(ctx, host.store, command, localF, nil, clock)
}

func (host *windowsRelayCapacityManagedHost) acknowledgeDrained(ctx context.Context,
	command *relayCapacityCommand) error {
	if !host.currentCommand(command) || ctx == nil || ctx.Err() != nil {
		return errRelayCapacityLifecycle
	}
	return host.session.acknowledgeCapacityDrained(ctx, command)
}
