//go:build linux || windows

package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/access"
)

func TestSharedCommunityConsentClosesAfterSQLiteCommitBeforeHostFinalize(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef",
		ServerID: fixture.runtime.serverID, CutoverDigest: fixture.runtime.cutoverDigest,
		RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("1", 64)}
	head.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
		scope.RelayID, scope.GenerationID, head.Sequence, head.OperationID, head.AuthorityDigest); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	prepares, finalizes := 0, 0
	guard, err := newCommunityDisclosureLedgerGuard(scope, head, 0,
		func(_ context.Context, _ relayCommunityAuthorityHead, _ int64, _ string) error {
			prepares++
			return nil
		},
		func(_ context.Context, _, _ relayCommunityAuthorityHead) error {
			finalizes++
			return errors.New("synthetic Host FINALIZE loss")
		})
	if err != nil {
		t.Fatal(err)
	}
	unregister, err := access.RegisterDisclosureCommitGuard(store.db, guard)
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	writer, err := store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := access.VerifyDisclosureGuarded(ctx, store.db, writer); err != nil {
		_ = writer.Rollback()
		t.Fatal(err)
	}
	owner := strings.Repeat("a", 64)
	if _, err := writer.ExecContext(ctx, `INSERT INTO community_disclosure_consents
		(relay_id,generation_id,owner_friends_profile_id,peer_friends_profile_id,community_profile_id,purpose,revision,state,
		friends_device_id,friends_roster_head,grant_id,community_device_id,action_digest,updated_at_ms)
		VALUES(?,?,?,?,?,?,1,'active',?,?,?,?,?,?)`, scope.RelayID, scope.GenerationID,
		owner, strings.Repeat("b", 64),
		strings.Repeat("c", 64), relaySharedCommunityPurpose, strings.Repeat("d", 64),
		strings.Repeat("e", 64), "grant", strings.Repeat("f", 64), strings.Repeat("2", 64),
		fixture.clock.UnixMilli()); err != nil {
		_ = writer.Rollback()
		t.Fatal(err)
	}
	if err := store.commit(ctx, writer); err != nil {
		t.Fatalf("ordinary Community availability lost: %v", err)
	}
	if prepares != 1 || finalizes != 1 || !guard.dirty {
		t.Fatalf("ambiguous Host FINALIZE did not close disclosure: prepare=%d finalize=%d dirty=%v",
			prepares, finalizes, guard.dirty)
	}
	confirmed, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := access.VerifyDisclosureGuarded(ctx, store.db, confirmed); err == nil {
		_ = confirmed.Rollback()
		t.Fatal("SQLite commit alone accepted as Host-finalized consent")
	}
	if _, err := readCommunityDisclosureHead(ctx, confirmed, scope, true); err != nil {
		_ = confirmed.Rollback()
		t.Fatalf("the test must have a locally consistent but untrusted head: %v", err)
	}
	_ = confirmed.Rollback()
	ordinary, err := store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ordinary.ExecContext(ctx, `UPDATE profiles SET nickname='Still available',revision=revision+1
		WHERE profile_id=?`, fixture.member.ProfileID); err != nil {
		_ = ordinary.Rollback()
		t.Fatal(err)
	}
	if err := store.commit(ctx, ordinary); err != nil {
		t.Fatalf("Community was blocked by optional disclosure Host: %v", err)
	}
}

func TestDisclosureStrictRejectsRolledBackHeadBeforeHostPrepare(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef",
		ServerID: fixture.runtime.serverID, CutoverDigest: fixture.runtime.cutoverDigest,
		RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID}
	genesis, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, genesis); err != nil {
		t.Fatal(err)
	}
	head := relayCommunityAuthorityHead{Sequence: 2, OperationID: strings.Repeat("1", 64)}
	head.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, genesis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := genesis.ExecContext(ctx, `INSERT INTO community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
		scope.RelayID, scope.GenerationID, head.Sequence, head.OperationID, head.AuthorityDigest); err != nil {
		t.Fatal(err)
	}
	if err := genesis.Commit(); err != nil {
		t.Fatal(err)
	}
	prepares := 0
	guard, err := newCommunityDisclosureLedgerGuard(scope, head, 0,
		func(context.Context, relayCommunityAuthorityHead, int64, string) error { prepares++; return nil },
		func(context.Context, relayCommunityAuthorityHead, relayCommunityAuthorityHead) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	unregister, err := access.RegisterDisclosureCommitGuard(store.db, guard)
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	writer, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := access.VerifyDisclosureStrict(ctx, store.db, writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExecContext(ctx, `UPDATE community_disclosure_authority SET sequence=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := access.CommitDisclosureStrict(ctx, store.db, writer, permit); err == nil {
		t.Fatal("rolled-back head passed strict Host commit")
	}
	if prepares != 0 || !guard.dirty {
		t.Fatalf("stale head reached Host PREPARE or stayed open: prepares=%d dirty=%v", prepares, guard.dirty)
	}
	check, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Rollback()
	current, err := readCommunityDisclosureHead(ctx, check, scope, true)
	if err != nil || current != head {
		t.Fatalf("failed strict commit changed durable head: %+v %v", current, err)
	}
	if err := access.VerifyDisclosureGuarded(ctx, store.db, check); err == nil {
		t.Fatal("dirty Host guard reopened disclosure")
	}
}
