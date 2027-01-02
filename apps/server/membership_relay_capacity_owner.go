package main

import (
	"context"

	"pawtalk/server/internal/relaypolicy"
)

func copyRelayCapacityOwnerOption[T any](option *T) *T {
	if option == nil {
		return nil
	}
	copy := *option
	return &copy
}

func copyRelayCapacityOwnerPolicy(base standaloneRelayPolicy) standaloneRelayPolicy {
	base.queue.DeviceBrokerBudget = copyRelayCapacityOwnerOption(base.queue.DeviceBrokerBudget)
	base.friendRequest = copyRelayCapacityOwnerOption(base.friendRequest)
	if base.friendRequest != nil {
		base.friendRequest.issuance = copyRelayCapacityOwnerOption(base.friendRequest.issuance)
		base.friendRequest.limits.DeviceBrokerBudget = copyRelayCapacityOwnerOption(base.friendRequest.limits.DeviceBrokerBudget)
	}
	base.attachments = copyRelayCapacityOwnerOption(base.attachments)
	base.checkpoint = copyRelayCapacityOwnerOption(base.checkpoint)
	base.directConsent = copyRelayCapacityOwnerOption(base.directConsent)
	if base.directConsent != nil {
		base.directConsent.sibling = copyRelayCapacityOwnerOption(base.directConsent.sibling)
		base.directConsent.candidate = copyRelayCapacityOwnerOption(base.directConsent.candidate)
	}
	base.signalPreKeys = copyRelayCapacityOwnerOption(base.signalPreKeys)
	base.rosterPublication = copyRelayCapacityOwnerOption(base.rosterPublication)
	base.enrollment = copyRelayCapacityOwnerOption(base.enrollment)
	base.operatorAccess = copyRelayCapacityOwnerOption(base.operatorAccess)
	base.invitePolicy = copyRelayCapacityOwnerOption(base.invitePolicy)
	base.pausedIngress = copyRelayCapacityOwnerOption(base.pausedIngress)
	base.intakeControl = copyRelayCapacityOwnerOption(base.intakeControl)
	base.resourcePressure = copyRelayCapacityOwnerOption(base.resourcePressure)
	base.grantInactivity = copyRelayCapacityOwnerOption(base.grantInactivity)
	return base
}

// newRelayCapacityQualifiedOwnerFactory is an opt-in bridge for a separately
// qualified Host authority transport and launch policy. Capacity proof alone
// cannot replace the existing observation and transition protocol. There is
// deliberately no production caller for the ordinary Community process yet.
func newRelayCapacityQualifiedOwnerFactory(store *membershipStore, binding relayHostBinding, genesis string,
	secret [32]byte, transport standaloneRelayHostTransport, base standaloneRelayPolicy,
) (func(relayCapacitySnapshot) (standaloneRelayOwner, error), error) {
	if store == nil || store.db == nil || !binding.valid() ||
		genesis != "" || secret == ([32]byte{}) || transport == nil ||
		!base.embeddedBroker || base.volatileBroker || base.qualifiedCapacity != nil || base.queue.DeviceBrokerBudget == nil ||
		base.openEmbeddedPayload == nil {
		return nil, errRelayCapacityApplication
	}
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	if _, _, err := relayBrokerBudgetPlan(scope, base); err != nil {
		return nil, errRelayCapacityApplication
	}
	// Freeze the trusted launch policy before the Host may deliver a later
	// snapshot. Its physical broker budget remains pinned across revisions.
	base = copyRelayCapacityOwnerPolicy(base)
	inactivityRecovery := &relayManagedInactivityRecovery{}
	return func(snapshot relayCapacitySnapshot) (standaloneRelayOwner, error) {
		if snapshot.relayID != binding.RelayID || snapshot.generation != binding.Generation ||
			!snapshot.allowsConnection(0, 0) {
			return nil, errRelayCapacityApplication
		}
		// A prior managed owner may retain already accepted activity after a
		// failed pause. Reconcile only under fresh Host proof before preparing
		// another owner; replay can advance F and requires another command.
		recoveryCtx, finish := context.WithTimeout(context.Background(), relayMaintenanceTimeout)
		recoveryErr := inactivityRecovery.reconcile(recoveryCtx)
		finish()
		if recoveryErr != nil {
			return nil, recoveryErr
		}
		policy, err := base.withQualifiedCapacity(snapshot)
		if err != nil {
			return nil, err
		}
		policy.managedInactivityRecovery = inactivityRecovery
		return func(ctx context.Context, writer *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
			if writer != store {
				return nil, nil, errRelayCapacityApplication
			}
			return prepareStandaloneRelayWithStartup(ctx, ctx, writer, binding, genesis, secret, transport, policy)
		}, nil
	}, nil
}

// The physical budget supplied above must already be pinned in SQLite before
// a capacity-managed owner prepares its broker. Initial broker provisioning
// belongs to a separately witnessed first-generation bootstrap.
func relayCapacityPinnedBrokerRequired(policy standaloneRelayPolicy, pinned bool) error {
	if policy.qualifiedCapacity != nil && !pinned {
		return errRelayCapacityApplication
	}
	return nil
}
