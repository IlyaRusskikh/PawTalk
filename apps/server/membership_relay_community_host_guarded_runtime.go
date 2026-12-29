package main

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"pawtalk/server/internal/access"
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
	client communityDisclosureHostRuntimeClient,
) (func(context.Context) error, error) {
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
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	serial, marker, err := readCommunityDisclosureSerials(ctx, tx)
	if err != nil || marker != serial {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := client.begin(ctx, head); err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	guard, err := newCommunityDisclosureLedgerGuard(scope, head, serial,
		client.prepare, client.finalize)
	if err != nil {
		return nil, err
	}
	unregister, err := access.RegisterDisclosureCommitGuard(db, guard)
	if err != nil {
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if err := tx.Rollback(); err != nil {
		guard.UnobservedCommit(err)
		unregister()
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	var once sync.Once
	var closeErr error
	return func(_ context.Context) error {
		once.Do(func() {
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
	}, nil
}
