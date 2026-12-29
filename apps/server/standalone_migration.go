package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type standaloneMigrationStore struct {
	*membershipStore
	identitySHA256 string
	archiveSHA256  string
	active         bool
}

// A missing file or an API 2 version belongs to normal startup. Once the
// migration version is present, failure to prove its checkpoint is terminal.
func openStandaloneMigrationStore(path string) (*standaloneMigrationStore, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	db, err := openMembershipReadOnly(path)
	if err != nil {
		return nil, err
	}
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil ||
		(version != membershipMigrationSchemaVersion && version != protectedDataSchemaVersion) {
		db.Close()
		return nil, err
	}
	authority, err := readFrozenMigrationAuthority(context.Background(), db)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("open migration checkpoint: %w", err)
	}
	return &standaloneMigrationStore{
		membershipStore: &membershipStore{db: db, now: time.Now}, identitySHA256: authority.hostIdentitySHA256, archiveSHA256: authority.archiveSHA256,
		active: version == protectedDataSchemaVersion,
	}, nil
}

func serveStandaloneMigration(ctx context.Context, store *membershipStore, path string, certificate tls.Certificate) error {
	writer, err := openMigrationImportDatabase(path)
	if err != nil {
		return err
	}
	defer writer.Close()
	importer := &membershipStore{db: writer, now: store.now}
	server := standaloneHTTPServer(newProtectedMigrationHandlerWithControl(store, importer, filepath.Dir(path)), certificate)
	server.ReadTimeout = 2 * time.Minute
	server.WriteTimeout = 2 * time.Minute
	return serveStandaloneTLS(ctx, server, "PawTalk migration maintenance ready.", nil)
}

func serveStandaloneProtectedRuntime(ctx context.Context, dir, path, archive string, state serverState, certificate tls.Certificate,
	relayOwner standaloneRelayOwner) error {
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		return err
	}
	defer db.Close()
	runtime, err := openProtectedRuntime(ctx, &membershipStore{db: db, now: time.Now}, dir, archive)
	if err != nil {
		return err
	}
	return serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, dir, relayOwner, nil)
}

func serveStandaloneRuntimeForOwner(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	roomDir string, relayOwner standaloneRelayOwner, listener net.Listener) error {
	return serveStandaloneRuntime(ctx, runtime, state, certificate, roomDir, relayOwner, listener,
		ordinaryStandaloneRuntimeOptions(runtime, roomDir, relayOwner))
}

type standaloneRuntimeOptions struct {
	requireRelay       bool
	mediaTempDirectory string
	// This immutable installed plan is consumed while the Relay is closed,
	// before the Host can issue its first capacity policy.
	bootstrapBrokerPolicy *standaloneRelayPolicy
	// An installed Host qualifier may attach the managed Relay only after
	// Community is ready. Ordinary launches leave this nil and stay closed.
	startManagedCapacity func(context.Context, *protectedRuntime, *relayLifecycleHTTP, string) (func(), error)
}

func serveStandaloneRuntime(ctx context.Context, runtime *protectedRuntime, state serverState, certificate tls.Certificate,
	roomDir string, relayOwner standaloneRelayOwner, listener net.Listener, options standaloneRuntimeOptions) error {
	if listener != nil {
		defer listener.Close()
	}
	var relay *relayMailboxHTTPHandler
	var releaseRelay func()
	relayOwned := false
	defer func() {
		if releaseRelay != nil && !relayOwned {
			releaseRelay()
		}
	}()
	if relayOwner == nil {
		if options.requireRelay {
			return errRelayHostObservationDenied
		}
		stopRelayCheck := startStandaloneRelayAuthorityCheck(ctx, runtime.store)
		defer stopRelayCheck()
		if options.startManagedCapacity == nil {
			stopWindowsHost := startWindowsOrdinaryRelayAuthorityObservation(ctx, runtime.store, roomDir)
			defer stopWindowsHost()
		}
		stopCapacityObservation := startStandaloneRelayCapacityObservationWithPolicy(
			ctx, runtime.store, roomDir, options.bootstrapBrokerPolicy)
		defer stopCapacityObservation()
	} else if options.requireRelay {
		var err error
		relay, releaseRelay, err = prepareStandaloneRelayForOwner(ctx, runtime.store, roomDir, relayOwner)
		if err != nil {
			return err
		}
	}
	media, err := startStandaloneMediaInDirectory(ctx, state, options.mediaTempDirectory)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	if err != nil {
		return err
	}
	defer media.shutdown()
	cfg := standaloneMediaConfig(state)
	cfg.UpdateCacheDir = filepath.Join(stateDir(), "update-cache")
	target, err := url.Parse(cfg.PresenceURL)
	if err != nil {
		return err
	}
	stopWorkers := runtime.startWorkers(ctx, cfg)
	defer stopWorkers()
	community := runtime.handlerWithVoice(cfg, target)
	lifecycle := newRelayLifecycleHTTP(community)
	if options.startManagedCapacity != nil {
		if relayOwner != nil || options.requireRelay {
			return errRelayHostObservationDenied
		}
		lifecycle = newManagedRelayLifecycleHTTP(community)
	}
	defer func() {
		// Attachment handlers have their own bounded two-minute deadline. If
		// one outlives that bound, keep its generation closed and unreleased.
		closing, cancel := context.WithTimeout(context.Background(), relayAttachmentHTTPTimeout+5*time.Second)
		defer cancel()
		if err := lifecycle.drain(closing); err != nil {
			log.Printf("DM Relay shutdown drain did not complete: %v", err)
		}
	}()
	if relayOwner != nil && !options.requireRelay {
		// A slow or unavailable Host must not delay Community readiness. The
		// owner still performs the complete Host and SQL qualification before
		// reopenQualified publishes any Relay route on this listener.
		ownerCtx, cancelOwner := context.WithCancel(ctx)
		ownerDone := make(chan struct{})
		go func() {
			defer close(ownerDone)
			if err := lifecycle.reopenQualified(ownerCtx, runtime, roomDir, relayOwner); err != nil && ownerCtx.Err() == nil {
				log.Print("DM Relay standalone authority is unavailable.")
			}
		}()
		defer func() {
			cancelOwner()
			<-ownerDone
		}()
	}
	if relay != nil {
		if !lifecycle.installPrepared(protectedStandaloneHTTPHandlerWithCommunity(runtime, community, relay), releaseRelay) {
			return errRelayHostObservationDenied
		}
		relayOwned = true
	}
	if options.startManagedCapacity != nil {
		stopManaged, err := options.startManagedCapacity(ctx, runtime, lifecycle, roomDir)
		if err != nil {
			if stopManaged != nil {
				stopManaged()
			}
			closing, cancel := context.WithTimeout(context.Background(), relayAttachmentHTTPTimeout+5*time.Second)
			_ = lifecycle.drain(closing)
			cancel()
			log.Print("DM Relay managed capacity is unavailable; Community remains active.")
		} else if stopManaged != nil {
			defer stopManaged()
		}
	}
	server := standaloneHTTPServer(lifecycle, certificate)
	if listener != nil {
		return serveStandaloneTLSListener(ctx, server, "PawTalk protected API 3 ready.", media.done, listener)
	}
	return serveStandaloneTLS(ctx, server, "PawTalk protected API 3 ready.", media.done)
}

func protectedStandaloneHTTPHandler(runtime *protectedRuntime, cfg config, target *url.URL, relay *relayMailboxHTTPHandler) http.Handler {
	return protectedStandaloneHTTPHandlerWithCommunity(runtime, runtime.handlerWithVoice(cfg, target), relay)
}

func protectedStandaloneHTTPHandlerWithCommunity(runtime *protectedRuntime, community http.Handler, relay *relayMailboxHTTPHandler) http.Handler {
	if relay == nil {
		return community
	}
	if !standaloneRelaySharesWriter(runtime.store, relay) {
		// Membership and Relay must observe the same database writer and authority fence.
		return community
	}
	var enrollment *protectedRelayEnrollmentHTTP
	if relay.enrollment != nil {
		enrollment, _ = newProtectedRelayEnrollmentHTTP(runtime, relay.mailbox.gate, *relay.enrollment)
	}
	gate := relay.mailbox.gate
	operator := newProtectedRelayOperatorHTTP(runtime, gate)
	var invitation *relayInvitationRedeemer
	if operator != nil {
		operator.mailbox = &relay.mailbox
		invitation = newRelayInvitationRedeemer(gate)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Pass the request unchanged before the Community mux can clean the path.
		if relayCapabilityHTTPNamespace(r.URL.Path) {
			relay.serveCapabilities(w, r)
			return
		}
		if r.URL.Path == relayMailboxHTTPPath || r.URL.Path == relayTypingHTTPPath {
			relay.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == relayInvitationUsePath {
			if invitation == nil {
				http.NotFound(w, r)
			} else {
				invitation.ServeHTTP(w, r)
			}
			return
		}
		if relayEnrollmentHTTPNamespace(r.URL.Path) {
			if enrollment == nil {
				http.NotFound(w, r)
			} else {
				enrollment.ServeHTTP(w, r)
			}
			return
		}
		if relayOperatorHTTPNamespace(r.URL.Path) {
			if operator == nil {
				http.NotFound(w, r)
			} else {
				operator.ServeHTTP(w, r)
			}
			return
		}
		if r.Method == http.MethodPost {
			switch r.URL.Path {
			case "/api/v3/member/leave", "/api/v3/moderation/member/kick", "/api/v3/moderation/member/ban":
				r = r.WithContext(context.WithValue(r.Context(), protectedDepartureRelayKey{}, protectedDepartureRelay{gate, operator}))
			}
		}
		community.ServeHTTP(w, r)
	})
}

func serveAutomaticMigration(ctx context.Context, dir, path string, migration *standaloneMigrationStore, state serverState,
	certificate tls.Certificate, relayOwner standaloneRelayOwner) error {
	digest, err := migrationFileSHA256(filepath.Join(dir, standaloneMigrationBackup))
	if err != nil || digest != migration.archiveSHA256 {
		return errors.New("automatic migration backup does not match the checkpoint")
	}
	maintenance, stop := context.WithCancel(ctx)
	defer stop()
	checked := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			var approved bool
			err := migration.db.QueryRowContext(maintenance, `SELECT EXISTS(
				SELECT 1 FROM sqlite_schema WHERE type='table' AND name='protected_migration_cutover_approval')`).Scan(&approved)
			if err != nil || approved {
				checked <- err
				stop()
				return
			}
			select {
			case <-maintenance.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	if err := serveStandaloneMigration(maintenance, migration.membershipStore, path, certificate); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	if err := <-checked; err != nil {
		return err
	}
	if _, err := activateStandaloneProtectedRuntime(ctx, dir, migration.archiveSHA256); err != nil {
		return err
	}
	return serveStandaloneProtectedRuntime(ctx, dir, path, migration.archiveSHA256, state, certificate, relayOwner)
}

func serveStandaloneTLS(ctx context.Context, server *http.Server, ready string, mediaDone chan error) error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", standalonePort))
	if err != nil {
		return err
	}
	defer listener.Close()
	return serveStandaloneTLSListener(ctx, server, ready, mediaDone, listener)
}

func serveStandaloneTLSListener(ctx context.Context, server *http.Server, ready string, mediaDone chan error, listener net.Listener) error {
	served := make(chan error, 1)
	go func() { served <- server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	log.Print(ready)
	var err error
	select {
	case <-ctx.Done():
	case mediaErr := <-mediaDone:
		mediaDone <- mediaErr // shutdown still owns the process exit result
		err = fmt.Errorf("media server exited: %v", mediaErr)
	case err = <-served:
	}
	shutdownStandaloneHTTP(server)
	return err
}
