//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestCommunityDisclosurePreparedHeadBindsFullProjection(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	genesis := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("a", 64)}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	genesis.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
		scope.RelayID, scope.GenerationID, genesis.Sequence, genesis.OperationID, genesis.AuthorityDigest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	read := func(full bool) (relayCommunityAuthorityHead, error) {
		t.Helper()
		tx, err := store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return readCommunityDisclosureHead(ctx, tx, scope, full)
	}
	if head, err := read(true); err != nil || head != genesis {
		t.Fatalf("genesis: %+v %v", head, err)
	}
	observeTx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest, nonce := strings.Repeat("d", 64), strings.Repeat("e", 64)
	observed := false
	observe := func(_ context.Context, head relayCommunityAuthorityHead, digest, proofNonce string) error {
		observed = true
		if head != genesis || digest != requestDigest || proofNonce != nonce {
			t.Fatal("Host observation did not bind the exact held transaction")
		}
		return nil
	}
	if head, err := observeCommunityDisclosureHeld(ctx, observeTx, scope, requestDigest, nonce, observe); err != nil || head != genesis || !observed {
		t.Fatalf("held observation: %+v %v", head, err)
	}
	observed = false
	if _, err := observeCommunityDisclosureHeld(ctx, observeTx, scope, requestDigest, "bad", observe); err == nil || observed {
		t.Fatal("malformed proof nonce reached Host")
	}
	if _, err := observeCommunityDisclosureHeld(ctx, observeTx, scope, requestDigest, nonce,
		func(context.Context, relayCommunityAuthorityHead, string, string) error {
			return errors.New("Host revoked")
		}); err == nil {
		t.Fatal("revoked Host anchor accepted")
	}
	if err := observeTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	operation := strings.Repeat("b", 64)
	mutated := false
	mutate := func(ctx context.Context, tx *sql.Tx) error {
		mutated = true
		_, err := tx.ExecContext(ctx, `INSERT INTO relay_admission_profile_bans
			(profile_id,banned,revision,changed_at_ms) VALUES(?,1,1,?)`, fixture.member.ProfileID, fixture.clock.UnixMilli())
		return err
	}
	denyHost := func(context.Context, relayCommunityAuthorityHead, int64, string) error {
		return errors.New("Host unavailable")
	}
	if _, err := commitPreparedCommunityDisclosure(ctx, store.db, scope, genesis, 2, operation, denyHost, mutate); err == nil || mutated {
		t.Fatal("Community disclosure mutation started without Host PREPARE")
	}
	prepared := func(_ context.Context, previous relayCommunityAuthorityHead, next int64, op string) error {
		if previous != genesis || next != 2 || op != operation {
			t.Fatal("wrong Host PREPARE")
		}
		return nil
	}
	next, err := commitPreparedCommunityDisclosure(ctx, store.db, scope, genesis, 2, operation, prepared, mutate)
	if err != nil || !mutated || next.Sequence != 2 || next.OperationID != operation ||
		next.AuthorityDigest == genesis.AuthorityDigest {
		t.Fatalf("prepared commit: %+v %v", next, err)
	}
	if observed, err := read(true); err != nil || observed != next {
		t.Fatalf("committed head: %+v %v", observed, err)
	}
	mutated = false
	if _, err := commitPreparedCommunityDisclosure(ctx, store.db, scope, genesis, 2, operation, prepared, mutate); err == nil || mutated {
		t.Fatal("stale predecessor replay changed authority")
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE relay_admission_profile_bans SET banned=0,revision=2
		WHERE profile_id=?`, fixture.member.ProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := read(true); !errors.Is(err, errCommunityDisclosureHead) {
		t.Fatal("an unobserved authority writer was accepted by the SQLite head")
	}
	rollbackTx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observeCommunityDisclosureHeld(ctx, rollbackTx, scope, requestDigest, nonce, observe); !errors.Is(err, errCommunityDisclosureHead) {
		t.Fatal("unverified projection reached Host observation")
	}
	if err := rollbackTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if observed, err := read(false); err != nil || observed != next {
		t.Fatalf("stored head changed: %+v %v", observed, err)
	}
	if _, err := store.db.ExecContext(ctx, `DROP TRIGGER community_disclosure_relay_admission_grants_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := read(true); !errors.Is(err, errCommunityDisclosureHead) {
		t.Fatal("downgraded schema without marker trigger was trusted")
	}
}
