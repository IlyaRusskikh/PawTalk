//go:build windows

package main

import (
	"context"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

// Build the installed owner only from the already confirmed scoped transfer.
// The returned factory never changes the physical broker budgets selected by
// Host. Managed lifecycle still requires a fresh Host proof for each OPEN.
func windowsRelayCapacityOwnerFactory(store *membershipStore,
	session *relayWindowsOrdinaryAuthoritySession, launch *relayCapacityLaunchPlan,
	resources relayWindowsTransferredResources, stateBinding, root, room string,
	requirePaused func(relayHostBinding) error, checkpoint *windowsRelayCheckpoint) (func(relayCapacitySnapshot) (standaloneRelayOwner, error), error) {
	if store == nil || store.db == nil || session == nil || session.client == nil ||
		launch == nil || requirePaused == nil || checkpoint == nil || !checkpoint.reusable ||
		checkpoint.stream == nil || checkpoint.stage == nil || session.secret == [32]byte{} ||
		session.genesis != "" || !session.binding.valid() ||
		!session.client.discovery.current() ||
		validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
		return nil, errRelayCapacityLifecycle
	}
	scope := relaypolicy.FriendCodeScope{RelayID: session.binding.RelayID,
		GenerationID: session.binding.Generation}
	base, err := relayCapacityOperatorPolicy(scope, launch, relayCapacityOperatorCapabilities{
		checkpointBinding: stateBinding, requirePaused: requirePaused,
	})
	if err != nil || base.openEmbeddedPayload != nil || !base.embeddedBroker ||
		base.queue.DeviceBrokerBudget == nil || base.checkpoint == nil {
		return nil, errRelayCapacityLifecycle
	}
	base = copyRelayCapacityOwnerPolicy(base)
	inactivityRecovery := &relayManagedInactivityRecovery{}
	return func(snapshot relayCapacitySnapshot) (standaloneRelayOwner, error) {
		if snapshot.relayID != scope.RelayID || snapshot.generation != scope.GenerationID ||
			!snapshot.allowsConnection(0, 0) ||
			validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
			return nil, errRelayCapacityLifecycle
		}
		// This factory is called only after a qualified Host capacity proof.
		// Replay the old owner's pending observations before preparing a new
		// handler, then require another fresh proof for the resulting F head.
		recoveryCtx, finish := context.WithTimeout(context.Background(), relayMaintenanceTimeout)
		recoveryErr := inactivityRecovery.reconcile(recoveryCtx)
		finish()
		if recoveryErr != nil {
			return nil, recoveryErr
		}
		policy, err := base.withQualifiedCapacity(snapshot)
		if err != nil {
			return nil, errRelayCapacityLifecycle
		}
		policy.managedInactivityRecovery = inactivityRecovery
		return func(ctx context.Context, writer *membershipStore, roomDir string) (*relayMailboxHTTPHandler, func(), error) {
			if ctx == nil || ctx.Err() != nil || writer != store || roomDir != room ||
				validateRelayWindowsTransferredResources(session, resources, root, room, stateBinding) != nil {
				return nil, nil, errRelayCapacityLifecycle
			}
			owner, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
			if err != nil {
				return nil, nil, errRelayCapacityLifecycle
			}
			bootstrap := &relayWindowsScopedBootstrap{
				relayWindowsBootstrap: relayWindowsBootstrap{
					pipe: session.client.transport.name, manager: session.client.transport.host,
					payload: resources.payload, secret: session.secret,
				},
				metadata: relayWindowsScopedBootstrapMetadata{
					relayHostBinding: session.binding, Policy: relayWindowsScopedBootstrapPolicy,
					StateBinding: stateBinding,
				},
				checkpointPipe: resources.checkpointPipe, checkpointStage: resources.checkpointStage,
				brokerDirectory: resources.broker,
			}
			return prepareScopedWindowsInstalledRelay(ctx, writer, root, room, owner,
				session.binding, "", policy, bootstrap, checkpoint, session.client.transport)
		}, nil
	}, nil
}
