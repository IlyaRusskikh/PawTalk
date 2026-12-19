//go:build windows

package main

import (
	"context"
	"fmt"

	"pawtalk/server/internal/relaypolicy"
)

// First-generation physical broker budgets are pinned only after the one-use
// ordinary Host session has delivered and confirmed exact scoped handles.
// This closed step grants no Relay owner, checkpoint or OPEN route.
func bootstrapWindowsSelectedBrokerBudgets(ctx context.Context, store *membershipStore,
	session *relayWindowsOrdinaryAuthoritySession, launch *relayCapacityLaunchPlan,
	resources relayWindowsTransferredResources, stateBinding, root, roomDir string) error {
	if ctx == nil || ctx.Err() != nil || store == nil || session == nil ||
		session.client == nil || !session.client.discovery.current() ||
		validateRelayWindowsTransferredResources(session, resources, root, roomDir, stateBinding) != nil {
		return errRelayCapacityLifecycle
	}
	scope := relaypolicy.FriendCodeScope{RelayID: session.binding.RelayID,
		GenerationID: session.binding.Generation}
	policy, err := relayCapacityOperatorPolicy(scope, launch, relayCapacityOperatorCapabilities{
		checkpointBinding: stateBinding,
		// This bootstrap does not open a checkpoint or Relay owner. It
		// cannot manufacture a Host pause attestation from local state.
		requirePaused: func(relayHostBinding) error { return errRelayCapacityLifecycle },
	})
	if err != nil {
		return fmt.Errorf("selected broker policy: %w", err)
	}
	policy.openEmbeddedPayload = func(requested relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
		if requested != scope || !session.client.discovery.current() ||
			validateRelayWindowsTransferredResources(session, resources, root, roomDir, stateBinding) != nil {
			return standaloneRelayEmbeddedPayload{}, errRelayCapacityLifecycle
		}
		files, err := openWindowsRelayAttachmentLease(scope, resources.payload)
		if err != nil {
			return standaloneRelayEmbeddedPayload{}, err
		}
		broker, err := openWindowsRelayBrokerLease(root, roomDir, session.binding, resources.broker,
			session.client.discovery.owner)
		if err != nil {
			_ = files.close()
			return standaloneRelayEmbeddedPayload{}, err
		}
		return standaloneRelayEmbeddedPayload{brokerDir: broker.path, files: files,
			close: func() { broker.close(); _ = files.close() }}, nil
	}
	if err := bootstrapInstalledRelayBrokerBudgets(ctx, store, session.binding, session.secret,
		session.client.transport, policy); err != nil {
		return fmt.Errorf("embedded broker setup: %w", err)
	}
	return nil
}
