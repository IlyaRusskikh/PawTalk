package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"log"
	"net"
	"sync/atomic"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Only the trusted launch owner selects this entry and supplies its qualified
// policy. The mounted Manager binding alone does not activate a mailbox.
func serveStandaloneLinuxRelay(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	roomDir string, policy standaloneRelayPolicy) error {
	return serveStandaloneLinuxRelayListener(ctx, runtime, state, certificate, roomDir, policy, nil)
}

func serveStandaloneLinuxRelayListener(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	roomDir string, policy standaloneRelayPolicy, listener net.Listener) error {
	return serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, roomDir, configuredStandaloneLinuxRelayOwner(policy), listener)
}

// Manager's canonical runtime binding identifies the private authority mount.
// A compiled launch owner still supplies the qualified policy and broker.
func configuredStandaloneLinuxRelayOwner(policy standaloneRelayPolicy) standaloneRelayOwner {
	return func(ctx context.Context, store *membershipStore, dir string) (*relayMailboxHTTPHandler, func(), error) {
		binding, operation, present, err := configuredStandaloneRelayIdentity()
		if err != nil || !present {
			return nil, nil, errRelayHostObservationDenied
		}
		return prepareStandaloneLinuxRelay(ctx, store, binding, operation, dir, policy)
	}
}

func prepareStandaloneLinuxRelay(ctx context.Context, store *membershipStore, binding relayHostBinding, genesis, roomDir string,
	policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func(), error) {
	transport, secret, err := newRelayComposeHostTransport(relayComposeAuthorityDirectory)
	if err != nil {
		return nil, nil, err
	}
	defer clear(secret[:])
	if policy.openEmbeddedPayload != nil {
		return nil, nil, errRelayHostObservationDenied
	}
	if policy.embeddedBroker && policy.checkpoint != nil {
		if policy.attachments == nil {
			return nil, nil, errRelayCheckpointWireDenied
		}
		// Refuse a malformed or unmounted checkpoint launch before startup
		// can durably pin a new generation's broker budget.
		qualified, err := qualifyRelayComposeCheckpointPolicy(ctx, *policy.checkpoint, policy.attachments.limits.MaxReservations)
		if err != nil {
			return nil, nil, err
		}
		stage, err := openRelayComposeCheckpointStage()
		if err != nil {
			return nil, nil, err
		}
		if err := stage.Close(); err != nil {
			return nil, nil, err
		}
		policy.checkpoint = &qualified
	}
	openPayload := func(scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
		return openLinuxStandaloneRelayPayload(roomDir, scope)
	}
	if policy.embeddedBroker {
		policy.openEmbeddedPayload = openPayload
	} else if policy.attachments != nil {
		if policy.attachments.files != nil || policy.attachments.openFiles != nil {
			return nil, nil, errRelayHostObservationDenied
		}
		policy.attachments = &standaloneRelayAttachmentPolicy{
			limits: policy.attachments.limits,
			openFiles: func(scope relaypolicy.FriendCodeScope) (relayAttachmentStore, func(), error) {
				payload, err := openPayload(scope)
				return payload.files, payload.close, err
			},
		}
	}
	// The private status offer can attest the registered writer guard only
	// while this exact owner is serving. A missing embedded status endpoint
	// keeps disclosure closed without affecting Community or ordinary Relay.
	var disclosureServing atomic.Bool
	disclosureServing.Store(true)
	var disclosureProbe *communityDisclosureGuardProbe
	if policy.embeddedBroker && policy.checkpoint != nil {
		disclosureProbe = &communityDisclosureGuardProbe{live: func() bool {
			return disclosureServing.Load() && ctx.Err() == nil
		}}
		policy.communityDisclosureProbe = disclosureProbe
	}
	handler, release, err := prepareStandaloneRelay(ctx, store, binding, genesis, secret, transport, policy)
	if err != nil {
		return nil, nil, err
	}
	if issuer, present, keyErr := configuredFriendDecisionIssuer(); keyErr != nil {
		log.Printf("Friend decision Host issuer unavailable: %v", keyErr)
	} else if present && handler.mailbox.gate != nil && handler.mailbox.gate.authority.protocol != 8 {
		scope, scopeErr := friendDecisionInstalledScope(ctx, store.db, binding)
		if scopeErr == nil {
			scopeErr = attachFriendDecisionHostIssuer(handler, binding, scope, secret,
				issuer, time.Now, transport.exchangeCommunityDisclosureHost)
		}
		if scopeErr != nil {
			log.Printf("Friend decision Host observation unavailable: %v", scopeErr)
		}
	}
	if disclosureProbe == nil {
		return handler, release, nil
	}
	return attachLinuxCommunityDisclosure(ctx, store, binding, secret,
		transport.exchangeCommunityDisclosureHost, handler, release, &disclosureServing, disclosureProbe)
}

// The Community writer guard may advance F during first activation. A managed
// capacity owner must start it before its first OPEN intent, rather than from
// the mailbox owner callback while OPEN confirmation is in flight.
func startLinuxCommunityDisclosureGuard(ctx context.Context, store *membershipStore, binding relayHostBinding,
	secret [32]byte, exchange exchangeCommunityDisclosureHost, probe *communityDisclosureGuardProbe,
) (func(*relayMailboxHTTPHandler), func()) {
	if store == nil || store.db == nil || probe == nil || exchange == nil {
		return nil, nil
	}
	plan, present, err := configuredCommunityDisclosureLaunchPlan(binding)
	if err != nil || !present || verifyCommunityDisclosureLaunchScope(ctx, store.db, plan.Scope) != nil {
		return nil, nil
	}
	client := communityDisclosureHostRuntimeClient{scope: plan.Scope, runtimeID: binding.RuntimeID,
		secret: secret, clock: time.Now, exchange: exchange}
	var closeGuard func(context.Context) error
	if plan.MigrationOperationID != nil {
		closeGuard, err = migrateCommunityDisclosureConsentUnderHost(ctx, store.db, plan.Scope,
			*plan.MigrationOperationID, client, probe)
	} else if plan.OperationID == nil {
		closeGuard, err = openCommunityDisclosureGuard(ctx, store.db, plan.Scope, client, probe)
	} else {
		closeGuard, err = openOrInstallCommunityDisclosureGuard(ctx, store.db, plan.Scope,
			*plan.OperationID, client, probe)
	}
	if err != nil || closeGuard == nil {
		// A failed B38 Host operation quarantines only disclosure.
		return nil, nil
	}
	attach := func(handler *relayMailboxHTTPHandler) {
		if err := attachCommonCommunityHostIssuer(handler, client, plan.IssuerPublicKey,
			relayStockCommonCommunityNativeQualified, probe); err != nil {
			log.Printf("Community disclosure Host issuer unavailable: %v", err)
		}
	}
	close := func() {
		if err := closeGuard(context.Background()); err != nil {
			log.Printf("Community disclosure Host runtime close failed: %v", err)
		}
	}
	return attach, close
}

// Directly selected owners use the same guarded Host activation after their
// own payload preparation; the managed path starts the guard before capacity.
func attachLinuxCommunityDisclosure(ctx context.Context, store *membershipStore, binding relayHostBinding,
	secret [32]byte, exchange exchangeCommunityDisclosureHost, handler *relayMailboxHTTPHandler,
	release func(), serving *atomic.Bool, probe *communityDisclosureGuardProbe,
) (*relayMailboxHTTPHandler, func(), error) {
	if store == nil || store.db == nil || handler == nil || release == nil || serving == nil || probe == nil || exchange == nil {
		return handler, release, nil
	}
	handler.mailbox.communityDisclosureProbe = probe
	releaseDisclosure := func() {
		serving.Store(false)
		release()
	}
	attach, closeGuard := startLinuxCommunityDisclosureGuard(ctx, store, binding, secret, exchange, probe)
	if attach != nil {
		attach(handler)
		if handler.mailbox.gate != nil && handler.mailbox.gate.authority.protocol == 8 {
			if err := attachQualifiedLinuxF8Issuer(ctx, store, binding, secret, exchange, handler, true); err != nil {
				log.Printf("F8 Host issuer unavailable: %v", err)
			}
		}
	}
	return handler, func() {
		releaseDisclosure()
		if closeGuard != nil {
			closeGuard()
		}
	}, nil
}

// F8 is a closed installed QA route. The environment key alone is never
// authority: the B38 writer guard must have opened against the same Host,
// and its exact launch scope must pin this key before any issuer is attached.
func attachQualifiedLinuxF8Issuer(ctx context.Context, store *membershipStore,
	binding relayHostBinding, secret [32]byte, exchange exchangeCommunityDisclosureHost,
	handler *relayMailboxHTTPHandler, disclosureGuardOpen bool) error {
	if !relayF8IssuerQAQualified || !relayStockCommonCommunityNativeQualified ||
		!disclosureGuardOpen || store == nil || store.db == nil || handler == nil ||
		handler.mailbox.gate == nil || handler.mailbox.gate.authority.protocol != 8 {
		return errFriendDecisionHostClient
	}
	issuer, present, err := configuredFriendDecisionIssuer()
	if err != nil || !present {
		return errFriendDecisionHostClient
	}
	plan, present, err := configuredCommunityDisclosureLaunchPlan(binding)
	if err != nil || !present || plan.IssuerPublicKey == "" ||
		plan.IssuerPublicKey != base64.RawURLEncoding.EncodeToString(issuer) ||
		verifyCommunityDisclosureLaunchScope(ctx, store.db, plan.Scope) != nil {
		return errFriendDecisionHostClient
	}
	scope, err := friendDecisionInstalledScope(ctx, store.db, binding)
	if err != nil || scope != plan.Scope {
		return errFriendDecisionHostClient
	}
	if err := attachFriendDecisionHostIssuer(handler, binding, scope, secret,
		ed25519.PublicKey(issuer), time.Now, exchange); err != nil {
		return err
	}
	handler.mailbox.friendDecisionV7Qualified = true
	return nil
}

func openLinuxStandaloneRelayPayload(roomDir string, scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
	lease, err := acquireRelayPayloadLease(roomDir)
	if err != nil {
		return standaloneRelayEmbeddedPayload{}, err
	}
	dirs, err := lease.openGeneration(scope)
	if err != nil {
		_ = lease.close()
		return standaloneRelayEmbeddedPayload{}, err
	}
	return standaloneRelayEmbeddedPayload{brokerDir: dirs.broker, files: lease, close: func() { _ = lease.close() }}, nil
}
