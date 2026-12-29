package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
)

// communityDisclosureLedgerGuard adapts a verified, already-open Host runtime
// to access.Store commits. Its constructor does not establish trust: the
// caller must first check the complete projection and begin the Host runtime
// before registering this guard on the Community DB.
type communityDisclosureLedgerGuard struct {
	scope    relayCommunityAuthorityScope
	mu       sync.Mutex
	expected relayCommunityAuthorityHead
	dirty    bool
	prepare  func(context.Context, relayCommunityAuthorityHead, int64, string) error
	finalize func(context.Context, relayCommunityAuthorityHead, relayCommunityAuthorityHead) error
}

func newCommunityDisclosureLedgerGuard(scope relayCommunityAuthorityScope, verified relayCommunityAuthorityHead,
	prepare func(context.Context, relayCommunityAuthorityHead, int64, string) error,
	finalize func(context.Context, relayCommunityAuthorityHead, relayCommunityAuthorityHead) error,
) (*communityDisclosureLedgerGuard, error) {
	if !scope.valid() || !verified.valid() || prepare == nil || finalize == nil {
		return nil, errCommunityDisclosureHead
	}
	return &communityDisclosureLedgerGuard{scope: scope, expected: verified, prepare: prepare, finalize: finalize}, nil
}

func (guard *communityDisclosureLedgerGuard) UnobservedCommit(error) {
	guard.mu.Lock()
	guard.dirty = true
	guard.mu.Unlock()
}

func (guard *communityDisclosureLedgerGuard) AtBegin(ctx context.Context, tx *sql.Tx) error {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if guard.dirty {
		return errCommunityDisclosureHead
	}
	current, err := readCommunityDisclosureHead(ctx, tx, guard.scope, true)
	if err != nil || current != guard.expected {
		guard.dirty = true
		return errors.Join(errCommunityDisclosureHead, err)
	}
	return nil
}

func (guard *communityDisclosureLedgerGuard) BeforeCommit(ctx context.Context, tx *sql.Tx) (func(context.Context, bool) error, error) {
	guard.mu.Lock()
	unlockDenied := func(err error) (func(context.Context, bool) error, error) {
		guard.dirty = true
		guard.mu.Unlock()
		return nil, errors.Join(errCommunityDisclosureHead, err)
	}
	if guard.dirty {
		guard.mu.Unlock()
		return nil, errCommunityDisclosureHead
	}
	previous, err := readCommunityDisclosureHead(ctx, tx, guard.scope, false)
	if err != nil || previous != guard.expected {
		return unlockDenied(err)
	}
	digest, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		return unlockDenied(err)
	}
	if digest == previous.AuthorityDigest {
		guard.mu.Unlock()
		return nil, nil
	}
	if previous.Sequence >= relayHostSafeInteger {
		return unlockDenied(errCommunityDisclosureHead)
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return unlockDenied(err)
	}
	operationID := hex.EncodeToString(random[:])
	successor := relayCommunityAuthorityHead{Sequence: previous.Sequence + 1,
		OperationID: operationID, AuthorityDigest: digest}
	if err := guard.prepare(ctx, previous, successor.Sequence, operationID); err != nil {
		return unlockDenied(err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.community_disclosure_authority
		SET sequence=?,operation_id=?,authority_digest=? WHERE id=1 AND sequence=?
		AND operation_id=? AND authority_digest=?`, successor.Sequence, successor.OperationID,
		successor.AuthorityDigest, previous.Sequence, previous.OperationID, previous.AuthorityDigest)
	if err != nil {
		return unlockDenied(err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return unlockDenied(err)
	}
	return func(ctx context.Context, committed bool) error {
		defer guard.mu.Unlock()
		if !committed {
			guard.dirty = true
			return errCommunityDisclosureHead
		}
		if err := guard.finalize(ctx, previous, successor); err != nil {
			guard.dirty = true
			return errors.Join(errCommunityDisclosureHead, err)
		}
		guard.expected = successor
		return nil
	}, nil
}
