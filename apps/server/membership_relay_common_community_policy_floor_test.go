//go:build linux || windows

package main

import (
	"strings"
	"testing"
)

func TestCommonCommunityPolicyFloorClosesAfterUnobservedPolicyWriter(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx := t.Context()
	store := fixture.runtime.store
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	digest, err := communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("a", 64), AuthorityDigest: digest}
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
		scope.RelayID, scope.GenerationID, head.Sequence, head.OperationID, head.AuthorityDigest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// A policy revision, even if a later writer restores the same row bytes,
	// must not let a cached Host observation authorize an old floor.
	if _, err := store.db.ExecContext(ctx, `UPDATE main.protected_policy SET revision=revision+1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE main.protected_policy SET revision=revision-1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	tx, err = store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := readCommunityDisclosureHead(ctx, tx, scope, true); err == nil {
		t.Fatal("restored policy revision reopened Host-verified disclosure")
	}
	if _, marker, err := readCommunityDisclosureSerials(ctx, tx); err != nil || marker < 2 {
		t.Fatalf("policy writer not tracked: marker=%d err=%v", marker, err)
	}
}
