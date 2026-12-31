//go:build windows

package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"time"

	"golang.org/x/sys/windows"
	"pawtalk/server/internal/relaypolicy"
)

// Build the installed owner only from the already confirmed scoped transfer.
// The returned factory never changes the physical broker budgets selected by
// Host. Managed lifecycle still requires a fresh Host proof for each OPEN.
func windowsRelayCapacityOwnerFactory(store *membershipStore,
	session *relayWindowsOrdinaryAuthoritySession, launch *relayCapacityLaunchPlan,
	resources relayWindowsTransferredResources, stateBinding, root, room string,
	requirePaused func(relayHostBinding) error, checkpoint *windowsRelayCheckpoint,
	lifecycles ...*relayLifecycleHTTP) (func(relayCapacitySnapshot) (standaloneRelayOwner, error), error) {
	if len(lifecycles) != 1 || lifecycles[0] == nil || store == nil || store.db == nil || session == nil || session.client == nil ||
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
		probe := &communityDisclosureGuardProbe{live: func() bool {
			lifecycle := lifecycles[0]
			lifecycle.mu.Lock()
			defer lifecycle.mu.Unlock()
			return lifecycle.active != nil && !lifecycle.managedClosed && !lifecycle.managedDraining
		}}
		policy.communityDisclosureProbe = probe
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
			handler, release, err := prepareScopedWindowsInstalledRelay(ctx, writer, root, room, owner,
				session.binding, "", policy, bootstrap, checkpoint, session.client.transport)
			if err != nil {
				return nil, nil, err
			}
			if err := attachWindowsFriendDecisionHostIssuer(ctx, handler, writer, session); err != nil {
				// Decision observation is separately qualified. Its failure must
				// not stop Community or the ordinary authorized Relay routes.
				log.Printf("Friend decision Windows Host issuer unavailable: %v", err)
			}
			closeGuard, err := openWindowsCommunityDisclosureOwnerGuard(ctx, writer, session, probe)
			if err != nil {
				// The independent disclosure lane is quarantined. The ordinary
				// installed Relay remains available under its own Host policy.
				log.Print("B38_GUARD_UNAVAILABLE")
				return handler, release, nil
			}
			client := communityDisclosureHostRuntimeClient{scope: session.disclosureScope,
				runtimeID: session.binding.RuntimeID, secret: session.secret,
				clock: time.Now, exchange: session.client.exchangeFrame}
			if err := attachCommonCommunityHostIssuer(handler, client,
				session.disclosureIssuerPublicKey, relayStockCommonCommunityNativeQualified, probe); err != nil {
				log.Print("B38_ISSUER_ATTACH_FAILED")
			}
			return handler, func() {
				probe.disable()
				release()
				if err := closeGuard(context.Background()); err != nil {
					log.Print("B38_GUARD_CLOSE_FAILED")
				} else {
					log.Print("B38_GUARD_CLOSE_SUCCEEDED")
				}
			}, nil
		}, nil
	}, nil
}

// Only the pinned native Host session may bridge the exact installed SQLite
// writer to the independent disclosure journal. An existing clean Host record
// is required; this path never self-arms or creates a genesis authority head.
func openWindowsCommunityDisclosureOwnerGuard(ctx context.Context, store *membershipStore,
	session *relayWindowsOrdinaryAuthoritySession, probe *communityDisclosureGuardProbe) (func(context.Context) error, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.db == nil || session == nil ||
		!session.native || session.client == nil || !session.client.discovery.current() ||
		session.secret == [32]byte{} || !session.binding.valid() {
		log.Print("B38_GUARD_PREREQUISITE_FAILED")
		return nil, errCommunityDisclosureHead
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		log.Print("B38_GUARD_SQL_BEGIN_FAILED")
		return nil, errCommunityDisclosureHead
	}
	defer tx.Rollback()
	scope, err := windowsCommunityDisclosureInstalledScope(ctx, tx, session.binding)
	if err != nil {
		log.Print("B38_GUARD_SCOPE_FAILED")
		return nil, err
	}
	if err := tx.Rollback(); err != nil {
		log.Print("B38_GUARD_SQL_CLOSE_FAILED")
		return nil, errCommunityDisclosureHead
	}
	session.disclosureScope = scope
	client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: session.binding.RuntimeID,
		secret: session.secret, clock: time.Now, exchange: session.client.exchangeFrame}
	if session.disclosureMigrationOperationID != "" {
		if session.disclosure != nil {
			log.Print("B38_GUARD_MIGRATION_CONFLICT")
			return nil, errCommunityDisclosureHead
		}
		closeGuard, err := migrateCommunityDisclosureConsentUnderHost(ctx, store.db, scope,
			session.disclosureMigrationOperationID, client, probe)
		if err != nil {
			log.Print("B38_GUARD_MIGRATION_FAILED")
		}
		return closeGuard, err
	}
	if session.disclosure != nil {
		if session.disclosure.Scope != scope || session.disclosure.OperationID == nil {
			log.Print("B38_GUARD_GENESIS_SCOPE_FAILED")
			return nil, errCommunityDisclosureHead
		}
		closeGuard, err := openOrInstallCommunityDisclosureGuard(ctx, store.db, scope,
			*session.disclosure.OperationID, client, probe)
		if err != nil {
			switch {
			case errors.Is(err, errCommunityDisclosureLaunchReopen):
				switch {
				case errors.Is(err, errCommunityDisclosureOpenHead):
					log.Print("B38_GUARD_REOPEN_HEAD_FAILED")
				case errors.Is(err, errCommunityDisclosureOpenSerial):
					log.Print("B38_GUARD_REOPEN_SERIAL_FAILED")
				case errors.Is(err, errCommunityDisclosureOpenHost):
					log.Print("B38_GUARD_REOPEN_HOST_FAILED")
				case errors.Is(err, errCommunityDisclosureOpenRegister):
					log.Print("B38_GUARD_REOPEN_REGISTER_FAILED")
				default:
					log.Print("B38_GUARD_REOPEN_OTHER_FAILED")
				}
			case errors.Is(err, errCommunityDisclosureGenesisCommit):
				log.Print("B38_GUARD_GENESIS_COMMIT_FAILED")
			case errors.Is(err, errCommunityDisclosureGenesisActivate):
				log.Print("B38_GUARD_GENESIS_ACTIVATE_FAILED")
			case errors.Is(err, errCommunityDisclosureGenesisConfirm):
				log.Print("B38_GUARD_GENESIS_CONFIRM_FAILED")
			default:
				log.Print("B38_GUARD_GENESIS_PREPARE_FAILED")
			}
		}
		return closeGuard, err
	}
	closeGuard, err := openCommunityDisclosureGuard(ctx, store.db, scope, client, probe)
	if err != nil {
		switch {
		case errors.Is(err, errCommunityDisclosureOpenHead):
			log.Print("B38_GUARD_REOPEN_HEAD_FAILED")
		case errors.Is(err, errCommunityDisclosureOpenSerial):
			log.Print("B38_GUARD_REOPEN_SERIAL_FAILED")
		case errors.Is(err, errCommunityDisclosureOpenHost):
			log.Print("B38_GUARD_REOPEN_HOST_FAILED")
		case errors.Is(err, errCommunityDisclosureOpenRegister):
			log.Print("B38_GUARD_REOPEN_REGISTER_FAILED")
		default:
			log.Print("B38_GUARD_REOPEN_OTHER_FAILED")
		}
	}
	return closeGuard, err
}

func windowsCommunityDisclosureInstalledScope(ctx context.Context, tx *sql.Tx,
	binding relayHostBinding) (relayCommunityAuthorityScope, error) {
	var denied relayCommunityAuthorityScope
	if ctx == nil || ctx.Err() != nil || tx == nil || !binding.valid() {
		return denied, errCommunityDisclosureHead
	}
	var serverID string
	var schema int
	projectionStore := &membershipStore{}
	if tx.QueryRowContext(ctx, `SELECT server_id FROM main.server_state WHERE id=1`).Scan(&serverID) != nil ||
		tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&schema) != nil {
		return denied, errCommunityDisclosureHead
	}
	if schema == protectedStandaloneSchemaVersion {
		if tx.QueryRowContext(ctx, `SELECT json_extract(receipt,'$.binding')
			FROM main.protected_standalone_bootstrap WHERE id=1`).Scan(&projectionStore.protectedBinding) != nil ||
			!validHexID(projectionStore.protectedBinding, 64) {
			return denied, errCommunityDisclosureHead
		}
	}
	cutover, err := projectionStore.readProtectedRelayCutover(ctx, tx, schema, serverID)
	if err != nil {
		return denied, errCommunityDisclosureHead
	}
	scope := relayCommunityAuthorityScope{Project: binding.Project, ServerID: serverID,
		CutoverDigest: cutover, RelayID: binding.RelayID, GenerationID: binding.Generation}
	if verifyCommunityDisclosureScopeSnapshot(ctx, tx, scope) != nil {
		return denied, errCommunityDisclosureHead
	}
	return scope, nil
}
