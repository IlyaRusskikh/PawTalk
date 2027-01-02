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
	scope                  relayCommunityAuthorityScope
	mu                     sync.Mutex
	expected               relayCommunityAuthorityHead
	expectedSerial         int64
	dirty                  bool
	prepare                func(context.Context, relayCommunityAuthorityHead, int64, string) error
	finalize               func(context.Context, relayCommunityAuthorityHead, relayCommunityAuthorityHead) error
	closeCapacityAdmission func()
}

func newCommunityDisclosureLedgerGuard(scope relayCommunityAuthorityScope, verified relayCommunityAuthorityHead, verifiedSerial int64,
	prepare func(context.Context, relayCommunityAuthorityHead, int64, string) error,
	finalize func(context.Context, relayCommunityAuthorityHead, relayCommunityAuthorityHead) error,
) (*communityDisclosureLedgerGuard, error) {
	if !scope.valid() || !verified.valid() || verifiedSerial < 0 || prepare == nil || finalize == nil {
		return nil, errCommunityDisclosureHead
	}
	return &communityDisclosureLedgerGuard{scope: scope, expected: verified, expectedSerial: verifiedSerial,
		prepare: prepare, finalize: finalize}, nil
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
	if !communityDisclosureTriggersPresent(ctx, tx) {
		guard.dirty = true
		return errCommunityDisclosureHead
	}
	current, err := readCommunityDisclosureHead(ctx, tx, guard.scope, false)
	if err != nil || current != guard.expected {
		guard.dirty = true
		return errors.Join(errCommunityDisclosureHead, err)
	}
	headSerial, markerSerial, err := readCommunityDisclosureSerials(ctx, tx)
	if err != nil || headSerial != guard.expectedSerial || markerSerial != headSerial {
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
	if !communityDisclosureTriggersPresent(ctx, tx) {
		return unlockDenied(errCommunityDisclosureHead)
	}
	previous, err := readCommunityDisclosureHead(ctx, tx, guard.scope, false)
	if err != nil || previous != guard.expected {
		return unlockDenied(err)
	}
	headSerial, markerSerial, err := readCommunityDisclosureSerials(ctx, tx)
	if err != nil || headSerial != guard.expectedSerial || markerSerial < headSerial {
		return unlockDenied(err)
	}
	if markerSerial == headSerial {
		guard.mu.Unlock()
		return nil, nil
	}
	digest, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		return unlockDenied(err)
	}
	if digest == previous.AuthorityDigest {
		if _, err := tx.ExecContext(ctx, `UPDATE main.community_disclosure_authority SET mutation_serial=?
			WHERE id=1 AND mutation_serial=?`, markerSerial, headSerial); err != nil {
			return unlockDenied(err)
		}
		return func(_ context.Context, committed bool) error {
			defer guard.mu.Unlock()
			if !committed {
				guard.dirty = true
				return errCommunityDisclosureHead
			}
			guard.expectedSerial = markerSerial
			return nil
		}, nil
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
	if guard.closeCapacityAdmission != nil {
		guard.closeCapacityAdmission()
	}
	if err := guard.prepare(ctx, previous, successor.Sequence, operationID); err != nil {
		return unlockDenied(err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.community_disclosure_authority
		SET sequence=?,operation_id=?,authority_digest=?,mutation_serial=? WHERE id=1 AND sequence=?
		AND operation_id=? AND authority_digest=? AND mutation_serial=?`, successor.Sequence, successor.OperationID,
		successor.AuthorityDigest, markerSerial, previous.Sequence, previous.OperationID, previous.AuthorityDigest, headSerial)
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
		guard.expectedSerial = markerSerial
		return nil
	}, nil
}
