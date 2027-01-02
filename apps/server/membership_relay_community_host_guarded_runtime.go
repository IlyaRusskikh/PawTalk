package main

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"pawtalk/server/internal/access"
)

type communityDisclosureLaunchPlan struct {
	Scope                relayCommunityAuthorityScope `json:"scope"`
	OperationID          *string                      `json:"operationId"`
	MigrationOperationID *string                      `json:"migrationOperationId,omitempty"`
	IssuerPublicKey      string                       `json:"issuerPublicKey,omitempty"`
}

var (
	errCommunityDisclosureOpenHead        = errors.New("disclosure open head unavailable")
	errCommunityDisclosureOpenSerial      = errors.New("disclosure open serial unavailable")
	errCommunityDisclosureOpenHost        = errors.New("disclosure open Host begin unavailable")
	errCommunityDisclosureOpenRegister    = errors.New("disclosure open guard registration unavailable")
	errCommunityDisclosureOpenSQLClose    = errors.New("disclosure open SQL close unavailable")
	errCommunityDisclosureGenesisCommit   = errors.New("disclosure genesis SQL commit unavailable")
	errCommunityDisclosureGenesisActivate = errors.New("disclosure genesis Host activation unavailable")
	errCommunityDisclosureGenesisConfirm  = errors.New("disclosure genesis guard confirmation unavailable")
	errCommunityDisclosureLaunchReopen    = errors.New("disclosure launch intent requires guarded reopen")
)

// openCommunityDisclosureGuard bridges a pre-existing, independently
// initialized Host record to the exact Community SQLite writer. A writer lock
// is held from the full local projection check through Host begin and guard
// registration. A failed begin leaves the Host runtime ambiguous and closes
// disclosure; it never prevents ordinary Community operation.
//
// The caller must pin the Host channel and must not publish the disclosure
// route until this returns. This function does not create the SQLite genesis
// head, provision an issuer key, or enable the public route.
func openCommunityDisclosureGuard(ctx context.Context, db *sql.DB, scope relayCommunityAuthorityScope,
	client communityDisclosureHostRuntimeClient, probes ...*communityDisclosureGuardProbe,
) (func(context.Context) error, error) {
	if len(probes) > 1 {
		return nil, errCommunityDisclosureHead
	}
	if db == nil || !scope.valid() || client.scope != scope || ctx.Err() != nil {
		return nil, errCommunityDisclosureHead
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	defer tx.Rollback()
	head, err := readCommunityDisclosureHead(ctx, tx, scope, true)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureOpenHead, err)
	}
	serial, marker, err := readCommunityDisclosureSerials(ctx, tx)
	if err != nil || marker != serial {
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureOpenSerial, err)
	}
	// The Host may durably record beginRuntime and lose only its response. A
	// second exact attempt uses a new authenticated nonce; the Host accepts it
	// only for this same live runtime and only after rechecking the projection.
	// A foreign or ambiguous runtime remains closed. Bound the retry so an
	// unavailable disclosure Host cannot stall the ordinary Relay indefinitely.
	beginErr := client.begin(ctx, head)
	if beginErr != nil && ctx.Err() == nil {
		beginErr = client.begin(ctx, head)
	}
	if beginErr != nil {
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureOpenHost, beginErr)
	}
	guard, err := newCommunityDisclosureLedgerGuard(scope, head, serial,
		client.prepare, client.finalize)
	if err != nil {
		return nil, err
	}
	if len(probes) == 1 && probes[0] != nil {
		guard.closeCapacityAdmission = probes[0].closeCapacityAdmission
	}
	unregister, err := access.RegisterDisclosureCommitGuard(db, guard)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureOpenRegister, err)
	}
	if err := tx.Rollback(); err != nil {
		guard.UnobservedCommit(err)
		unregister()
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureOpenSQLClose, err)
	}
	var probe *communityDisclosureGuardProbe
	if len(probes) == 1 {
		probe = probes[0]
	}
	if probe != nil && !probe.enable(guard, client.runtimeID) {
		guard.UnobservedCommit(errCommunityDisclosureHead)
		unregister()
		return nil, errCommunityDisclosureHead
	}
	return closeCommunityDisclosureGuard(db, scope, client, guard, unregister, probe), nil
}

// installCommunityDisclosureGenesisUnderGuard is run by the main Server
// process only after an operator has armed the exact Host activation intent.
// Registering on this live DB handle before commit closes the gap between the
// first SQLite head and independent Host activation. A failed or ambiguous
// Host activation leaves disclosure off and requires explicit recovery.
func installCommunityDisclosureGenesisUnderGuard(ctx context.Context, db *sql.DB,
	scope relayCommunityAuthorityScope, operationID string, client communityDisclosureHostRuntimeClient,
	probes ...*communityDisclosureGuardProbe,
) (func(context.Context) error, error) {
	if len(probes) > 1 {
		return nil, errCommunityDisclosureHead
	}
	if db == nil || !scope.valid() || client.scope != scope ||
		!validHexID(operationID, 64) || ctx.Err() != nil {
		return nil, errCommunityDisclosureHead
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	defer tx.Rollback()
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	digest, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: operationID, AuthorityDigest: digest}
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
		scope.RelayID, scope.GenerationID, head.Sequence, head.OperationID, head.AuthorityDigest); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	guard, err := newCommunityDisclosureLedgerGuard(scope, head, 0, client.prepare, client.finalize)
	if err != nil {
		return nil, err
	}
	if len(probes) == 1 && probes[0] != nil {
		guard.closeCapacityAdmission = probes[0].closeCapacityAdmission
	}
	unregister, err := access.RegisterDisclosureCommitGuard(db, guard)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := tx.Commit(); err != nil {
		guard.UnobservedCommit(err)
		unregister()
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureGenesisCommit, err)
	}
	activateErr := client.activate(ctx, head)
	if activateErr != nil && ctx.Err() == nil {
		activateErr = client.activate(ctx, head)
	}
	if activateErr != nil {
		guard.UnobservedCommit(activateErr)
		unregister()
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureGenesisActivate, activateErr)
	}
	confirmed, err := db.BeginTx(ctx, nil)
	if err != nil {
		guard.UnobservedCommit(err)
		unregister()
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureGenesisConfirm, err)
	}
	if err := guard.AtBegin(ctx, confirmed); err != nil {
		_ = confirmed.Rollback()
		unregister()
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureGenesisConfirm, err)
	}
	if err := confirmed.Rollback(); err != nil {
		guard.UnobservedCommit(err)
		unregister()
		return nil, errors.Join(errCommunityDisclosureHead, errCommunityDisclosureGenesisConfirm, err)
	}
	var probe *communityDisclosureGuardProbe
	if len(probes) == 1 {
		probe = probes[0]
	}
	if probe != nil && !probe.enable(guard, client.runtimeID) {
		guard.UnobservedCommit(errCommunityDisclosureHead)
		unregister()
		return nil, errCommunityDisclosureGenesisConfirm
	}
	return closeCommunityDisclosureGuard(db, scope, client, guard, unregister, probe), nil
}

// An authenticated launch intent can outlive the first successful activation
// while the same Server process refreshes its Relay owner. Existing disclosure
// objects must be reopened against the independent Host head, never created
// again. Even a partial schema takes the reopen path and fails closed.
func openOrInstallCommunityDisclosureGuard(ctx context.Context, db *sql.DB,
	scope relayCommunityAuthorityScope, operationID string, client communityDisclosureHostRuntimeClient,
	probes ...*communityDisclosureGuardProbe,
) (func(context.Context) error, error) {
	if ctx == nil || ctx.Err() != nil || db == nil || !scope.valid() || client.scope != scope ||
		!validHexID(operationID, 64) || len(probes) > 1 {
		return nil, errCommunityDisclosureHead
	}
	var count int64
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_schema
		WHERE lower(name) GLOB 'community_disclosure_*'`).Scan(&count); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if count != 0 {
		closeGuard, err := openCommunityDisclosureGuard(ctx, db, scope, client, probes...)
		if err != nil {
			return nil, errors.Join(errCommunityDisclosureLaunchReopen, err)
		}
		return closeGuard, nil
	}
	// A stale intent after local rollback may reach SQLite genesis, but Host
	// activate still requires its independently retained armed operation. Any
	// refusal quarantines disclosure; ordinary Community remains available.
	return installCommunityDisclosureGenesisUnderGuard(ctx, db, scope, operationID, client, probes...)
}

func closeCommunityDisclosureGuard(db *sql.DB, scope relayCommunityAuthorityScope,
	client communityDisclosureHostRuntimeClient, guard *communityDisclosureLedgerGuard,
	unregister func(), probe *communityDisclosureGuardProbe,
) func(context.Context) error {
	var once sync.Once
	var closeErr error
	return func(_ context.Context) error {
		once.Do(func() {
			probe.disable()
			// The HTTP owner must already be drained. Keep the guard installed
			// until the Host verifies the committed head and records closure.
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			closing, err := db.BeginTx(closeCtx, nil)
			if err != nil {
				closeErr = errors.Join(errCommunityDisclosureHead, err)
			} else {
				defer closing.Rollback()
				if err := guard.AtBegin(closeCtx, closing); err != nil {
					closeErr = errors.Join(errCommunityDisclosureHead, err)
				} else if current, err := readCommunityDisclosureHead(closeCtx, closing, scope, true); err != nil {
					closeErr = errors.Join(errCommunityDisclosureHead, err)
				} else if err := client.end(closeCtx, current); err != nil {
					closeErr = errors.Join(errCommunityDisclosureHead, err)
				}
			}
			// A failed closure leaves the Host runtime open, requiring
			// explicit recovery. Community remains available.
			guard.UnobservedCommit(closeErr)
			unregister()
		})
		return closeErr
	}
}
