package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"path/filepath"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The trusted host starts this worker only with its reset lifetime lease, an
// offline verified room volume, and private stdin/stdout. It opens no listener.
func runStandaloneRelayResetWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayResetWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runRelayResetWorker(ctx context.Context, dataDir string, input io.Reader, output io.Writer) error {
	wire := relayResetWorkerPipe{input: bufio.NewReaderSize(input, relayResetWorkerLimit+1), output: output}
	config, secret, err := wire.configuration(ctx)
	if err != nil {
		return err
	}
	if config.RetirementDigest != "" {
		return errRelayResetWorkerProtocol
	}
	defer clear(secret[:])
	path := filepath.Join(dataDir, membershipDatabaseFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errRelayServerAuthorityMismatch
	}
	lease, err := acquireRelayPayloadLease(dataDir)
	if err != nil {
		return err
	}
	defer lease.close()
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != membershipSchemaVersion && version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion {
		return errRelayServerAuthorityMismatch
	}
	store := &membershipStore{db: db, now: time.Now}
	authority := startupRelayAuthority(store, config.Binding)
	if config.DenyPolicy != nil && config.DenyPolicy.Protocol == 4 {
		authority.protocol = 4
	}
	previous := relaypolicy.FriendCodeScope{RelayID: config.PreviousRelayID, GenerationID: config.PreviousGeneration}
	if plan, negotiated := config.denyPolicyPlan(); negotiated {
		source, err := authority.stoppedDenyPolicySource(ctx, config, plan)
		if err != nil {
			return err
		}
		if source == nil {
			err = lease.retireGeneration(plan.Previous, authority.scope)
		} else {
			err = lease.retireRestoredPayload(authority.scope, config.Head.Operation)
		}
		if err != nil {
			return err
		}
		return wire.commitDenyPolicyReset(ctx, authority, config, plan, secret, source, time.Now)
	}
	planned, err := planRelayGenesis(ctx, authority.scope, config.Head.Operation)
	if err != nil || planned != config.Head {
		return errRelayServerAuthorityMismatch
	}
	var restoredSource *relayResetSource
	if config.RestoreOperation != "" {
		source, checkErr := authority.inspectRestoredResetSource(ctx, config.Head)
		if checkErr != nil {
			return checkErr
		}
		restoredSource = &source
		if source.committed {
			err = lease.verifyRetiredRestoredPayload(authority.scope, config.Head.Operation)
		} else {
			err = lease.retireRestoredPayload(authority.scope, config.Head.Operation)
		}
	} else {
		applied, checkErr := authority.hasResetTarget(ctx, previous, config.Head)
		if checkErr != nil {
			return checkErr
		}
		if applied {
			err = lease.verifyRetiredGeneration(previous, authority.scope)
		} else {
			err = lease.retireGeneration(previous, authority.scope)
		}
	}
	if err != nil {
		return err
	}
	return wire.commit(ctx, store, config, secret, restoredSource)
}
