package access

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// DisclosureCommitGuard is optional. A Host outage may close only the
// auxiliary Community disclosure feature; ordinary Community commits still
// proceed. BeforeCommit runs after the policy mutation but before SQLite
// commit, in the same writer transaction.
type DisclosureCommitGuard interface {
	// AtBegin compares the unmodified snapshot with the last Host-verified head.
	AtBegin(context.Context, *sql.Tx) error
	// The returned completion runs exactly once after the SQLite commit attempt.
	// committed=false includes ambiguous commit failures and must close disclosure.
	BeforeCommit(context.Context, *sql.Tx) (func(context.Context, bool) error, error)
	UnobservedCommit(error)
}

func BeginDisclosureGuarded(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if value, registered := disclosureCommitGuards.Load(db); registered {
		guard := value.(DisclosureCommitGuard)
		if err := guard.AtBegin(ctx, tx); err != nil {
			// The independent disclosure path closes, while the ordinary
			// Community transaction remains available.
			guard.UnobservedCommit(err)
		}
	}
	return tx, nil
}

var disclosureCommitGuards sync.Map // *sql.DB -> DisclosureCommitGuard

func RegisterDisclosureCommitGuard(db *sql.DB, guard DisclosureCommitGuard) (func(), error) {
	if db == nil || guard == nil {
		return nil, errors.New("Invalid Community disclosure commit guard")
	}
	if _, loaded := disclosureCommitGuards.LoadOrStore(db, guard); loaded {
		return nil, errors.New("Community disclosure commit guard already registered")
	}
	return func() { disclosureCommitGuards.CompareAndDelete(db, guard) }, nil
}

// InvalidateDisclosureGuard closes the auxiliary disclosure runtime before a
// reset, restore or schema transition whose old Host scope cannot be carried
// forward. It has no effect on ordinary Community availability.
func InvalidateDisclosureGuard(db *sql.DB, reason error) {
	if value, registered := disclosureCommitGuards.Load(db); registered {
		value.(DisclosureCommitGuard).UnobservedCommit(reason)
	}
}

// VerifyDisclosureGuarded is for optional disclosure operations that must
// fail closed when Host PREPARE/FINALIZE is unavailable. Ordinary Community
// writers intentionally keep their separate availability policy. Call once
// before the disclosure mutation and again in a fresh transaction after its
// commit, while holding the caller's runtime fence; a successful ordinary
// SQLite commit alone is not confirmation of Host freshness.
func verifiedDisclosureGuard(ctx context.Context, db *sql.DB, tx *sql.Tx) (DisclosureCommitGuard, error) {
	if db == nil || tx == nil || ctx.Err() != nil {
		return nil, errors.New("Community disclosure guard unavailable")
	}
	value, registered := disclosureCommitGuards.Load(db)
	if !registered {
		return nil, errors.New("Community disclosure guard unavailable")
	}
	if err := value.(DisclosureCommitGuard).AtBegin(ctx, tx); err != nil {
		return nil, errors.Join(errors.New("Community disclosure guard unavailable"), err)
	}
	current, stillRegistered := disclosureCommitGuards.Load(db)
	if !stillRegistered || current != value {
		return nil, errors.New("Community disclosure guard unavailable")
	}
	return value.(DisclosureCommitGuard), nil
}

func VerifyDisclosureGuarded(ctx context.Context, db *sql.DB, tx *sql.Tx) error {
	_, err := verifiedDisclosureGuard(ctx, db, tx)
	return err
}

// DisclosureStrictPermit proves that this exact transaction was checked
// against the current Host guard before its first authority-bearing write.
// A permit cannot be reused or transferred to another transaction.
type DisclosureStrictPermit struct {
	db    *sql.DB
	tx    *sql.Tx
	guard DisclosureCommitGuard
	used  atomic.Bool
}

// VerifyDisclosureStrict must run on the clean, Host-verified snapshot before
// mutating any disclosure authority row in tx. Pass its permit to the strict
// commit of the same transaction; an ordinary post-mutation recheck is invalid.
func VerifyDisclosureStrict(ctx context.Context, db *sql.DB, tx *sql.Tx) (*DisclosureStrictPermit, error) {
	guard, err := verifiedDisclosureGuard(ctx, db, tx)
	if err != nil {
		return nil, err
	}
	return &DisclosureStrictPermit{db: db, tx: tx, guard: guard}, nil
}

func (s *Store) begin(ctx context.Context) (*sql.Tx, error) {
	return BeginDisclosureGuarded(ctx, s.db)
}

// Every Store-owned transaction uses this path. A failed Host PREPARE rolls
// back only the attempted disclosure ledger update to a savepoint. It never
// converts an otherwise valid Community action into a Host dependency.
func (s *Store) commit(ctx context.Context, tx *sql.Tx) error {
	return CommitDisclosureGuarded(ctx, s.db, tx)
}

// CommitDisclosureGuarded is also used by the legacy membershipStore writers
// that share this SQLite database. The guard is registered on the exact DB
// handle during a verified Host runtime, never inferred from restored data.
func CommitDisclosureGuarded(ctx context.Context, db *sql.DB, tx *sql.Tx) error {
	value, registered := disclosureCommitGuards.Load(db)
	if !registered {
		return tx.Commit()
	}
	guard := value.(DisclosureCommitGuard)
	if _, err := tx.ExecContext(ctx, `SAVEPOINT community_disclosure_commit`); err != nil {
		guard.UnobservedCommit(err)
		return tx.Commit()
	}
	finish, err := guard.BeforeCommit(ctx, tx)
	if err != nil {
		guard.UnobservedCommit(err)
		if _, rollbackErr := tx.ExecContext(ctx, `ROLLBACK TO community_disclosure_commit`); rollbackErr != nil {
			return rollbackErr
		}
		finish = nil
	}
	if _, err := tx.ExecContext(ctx, `RELEASE community_disclosure_commit`); err != nil {
		if finish != nil {
			_ = finish(context.WithoutCancel(ctx), false)
		}
		guard.UnobservedCommit(err)
		return err
	}
	if err := tx.Commit(); err != nil {
		if finish != nil {
			_ = finish(context.WithoutCancel(ctx), false)
		}
		guard.UnobservedCommit(err)
		return err
	}
	if finish != nil {
		// A successful Community commit must not become a failed user action when
		// Host FINALIZE is unavailable. The prepared Host record then keeps
		// disclosure closed until verified recovery.
		finalizeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := finish(finalizeCtx, true); err != nil {
			guard.UnobservedCommit(err)
		}
	}
	return nil
}

// CommitDisclosureStrict is reserved for optional authority writes such as
// stored disclosure consent. Unlike ordinary Community writes, a failed Host
// PREPARE must roll back the entire SQLite transaction, including the consent.
// A failed FINALIZE after SQLite commit is necessarily ambiguous: report it and
// leave the guard dirty. The caller must pass the permit obtained before the
// first mutation and must not return a successful consent on either failure.
func CommitDisclosureStrict(ctx context.Context, db *sql.DB, tx *sql.Tx, permit *DisclosureStrictPermit) error {
	// Repeating AtBegin here would reject this transaction's own mutation
	// marker. The one-use permit binds the earlier clean-snapshot check to
	// this transaction and this exact registered Host guard.
	if db == nil || tx == nil || ctx.Err() != nil || permit == nil ||
		permit.db != db || permit.tx != tx || !permit.used.CompareAndSwap(false, true) {
		if tx != nil {
			_ = tx.Rollback()
		}
		return errors.New("Community disclosure guard unavailable")
	}
	value, registered := disclosureCommitGuards.Load(db)
	if !registered || value != permit.guard {
		_ = tx.Rollback()
		return errors.New("Community disclosure guard unavailable")
	}
	guard := value.(DisclosureCommitGuard)
	finish, err := guard.BeforeCommit(ctx, tx)
	if err != nil {
		guard.UnobservedCommit(err)
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		if finish != nil {
			_ = finish(context.WithoutCancel(ctx), false)
		}
		guard.UnobservedCommit(err)
		return err
	}
	if finish != nil {
		finalizeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := finish(finalizeCtx, true); err != nil {
			guard.UnobservedCommit(err)
			return err
		}
	}
	return nil
}
