package main

import (
	"context"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The verified launcher supplies the qualified policies and broker. Proving
// the current host authority does not grant mailbox use.
type standaloneRelayPolicy struct {
	sessions      relaySessionLimits
	authorize     authorizeRelaySession
	directRoute   authorizeRelayDirectRoute
	broker        relayDeviceBroker
	queue         relaypolicy.FriendRequestQueueLimits
	maxTTL        time.Duration
	maxInFlight   int
	friendRequest *relayFriendRequestPolicy
	signalPreKeys *relaySignalPreKeyPolicy
	attachments   *standaloneRelayAttachmentPolicy
}

// A qualified launch owner opens the trusted generation store and keeps it
// alive until the Relay server has shut down and joined its requests.
type standaloneRelayAttachmentPolicy struct {
	files relayAttachmentStore
	// Open a runtime-owned store only once the exact Manager binding is verified.
	openFiles func(relaypolicy.FriendCodeScope) (relayAttachmentStore, func(), error)
	limits    relaypolicy.AttachmentLimits
}

type standaloneRelayHostTransport interface {
	observe(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error)
	genesis(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error)
	transition(context.Context, relayHostTransitionRequest) (relayHostObservationResponse, error)
}

func prepareStandaloneRelay(ctx context.Context, store *membershipStore, binding relayHostBinding, genesis string,
	secret [32]byte, transport standaloneRelayHostTransport, policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	if policy.broker == nil || policy.directRoute == nil || policy.maxTTL <= 0 || policy.maxInFlight <= 0 ||
		policy.queue.MaxEnvelopeBytes <= 0 || policy.queue.MaxReservedBytes <= 0 || policy.queue.MaxReservations <= 0 {
		return nil, nil, errRelayHostObservationDenied
	}
	sessions, err := newManagedRelaySessionRuntime(store, binding, policy.sessions, time.Now, policy.authorize)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyOrInitializeRelayStartup(ctx, store, binding, genesis, secret,
		time.Now, transport.observe, transport.genesis); err != nil {
		sessions.stop()
		return nil, nil, err
	}
	gate := &relayAuthorityGate{
		authority: startupRelayAuthority(store, binding), runtime: sessions, project: binding.Project,
		secret: secret, clock: time.Now, observe: transport.observe, transition: transport.transition,
	}
	mailbox := relayDeviceMailbox{
		gate: gate, broker: policy.broker, limits: policy.queue, maxTTL: policy.maxTTL, authorize: policy.directRoute,
		friendRequests: policy.friendRequest, signalPreKeys: policy.signalPreKeys,
	}
	stop := sessions.stop
	if policy.attachments != nil {
		files := policy.attachments.files
		if open := policy.attachments.openFiles; open != nil {
			var closeFiles func()
			files, closeFiles, err = open(gate.authority.scope)
			if err != nil {
				stop()
				return nil, nil, err
			}
			stop = func() {
				sessions.stop()
				closeFiles()
			}
		}
		mailbox.attachments, err = newRelayAttachmentMailbox(gate, files, policy.directRoute, policy.attachments.limits)
		if err != nil {
			stop()
			return nil, nil, err
		}
	}
	stopMaintenance := startStandaloneRelayMaintenance(ctx, mailbox, relayMaintenanceInterval)
	return newRelayMailboxHTTPHandler(mailbox, policy.maxInFlight).(*relayMailboxHTTPHandler), func() {
		stopMaintenance()
		stop()
	}, nil
}
