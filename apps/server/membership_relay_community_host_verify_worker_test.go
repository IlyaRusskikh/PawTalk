//go:build linux || windows

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCommunityDisclosureVirginWorkerRejectsPreviousHeadAndForeignScope(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	var databaseSeq int
	var databaseName, path string
	if err := store.db.QueryRowContext(t.Context(), `PRAGMA database_list`).Scan(&databaseSeq, &databaseName, &path); err != nil {
		t.Fatal(err)
	}
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	request := communityDisclosureVirginRequest{Scope: scope, Nonce: strings.Repeat("a", 64)}
	encode := func() []byte {
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if receipt, err := verifyCommunityDisclosureVirginSnapshot(t.Context(), path, encode()); err != nil ||
		receipt.Schema != 1 || receipt.Scope != scope || receipt.Nonce != request.Nonce {
		t.Fatalf("virgin installed scope refused: %+v %v", receipt, err)
	}
	request.Scope.GenerationID = strings.Repeat("d", 64)
	if _, err := verifyCommunityDisclosureVirginSnapshot(t.Context(), path, encode()); err == nil {
		t.Fatal("foreign generation accepted")
	}
	request.Scope = scope
	if _, err := store.db.ExecContext(t.Context(), `CREATE TABLE community_disclosure_authority(id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyCommunityDisclosureVirginSnapshot(t.Context(), path, encode()); err == nil {
		t.Fatal("previous disclosure head accepted as new genesis")
	}
}

func TestCommunityDisclosureVerifyWorkerReadsIndependentSnapshot(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	ctx := t.Context()
	var databaseSeq int
	var databaseName, path string
	if err := store.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&databaseSeq, &databaseName, &path); err != nil || path == "" {
		t.Fatalf("fixture database path unavailable: %v", err)
	}
	scope := relayCommunityAuthorityScope{Project: "pawtalk-012345abcdef", ServerID: fixture.runtime.serverID,
		CutoverDigest: fixture.runtime.cutoverDigest, RelayID: fixture.scope.RelayID,
		GenerationID: fixture.scope.GenerationID}
	head := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("a", 64)}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCommunityDisclosureHeadSchema(ctx, tx); err != nil {
		t.Fatal(err)
	}
	head.AuthorityDigest, err = communityDisclosureAuthorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO community_disclosure_authority
		(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
		VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
		scope.RelayID, scope.GenerationID, head.Sequence, head.OperationID, head.AuthorityDigest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	request := communityDisclosureVerifyRequest{Scope: scope, Head: head, Nonce: strings.Repeat("b", 64)}
	wire, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(raw []byte, want bool) {
		t.Helper()
		receipt, err := verifyCommunityDisclosureSnapshot(ctx, path, raw)
		if want && (err != nil || receipt.Schema != 1 || receipt.Head != head || receipt.Nonce != request.Nonce) {
			t.Fatalf("valid independent snapshot rejected: %+v %v", receipt, err)
		}
		if !want && err == nil {
			t.Fatal("unverified snapshot accepted")
		}
	}
	verify(wire, true)
	verify([]byte(strings.Replace(string(wire), `"nonce":"`+request.Nonce+`"`, `"nonce":"`+request.Nonce+`","nonce":"`+request.Nonce+`"`, 1)), false)
	wrong := request
	wrong.Head.OperationID = strings.Repeat("c", 64)
	bad, _ := json.Marshal(wrong)
	verify(bad, false)
	wrong = request
	wrong.Scope.GenerationID = strings.Repeat("d", 64)
	bad, _ = json.Marshal(wrong)
	verify(bad, false)
	// The head row cannot self-assert a different room identity. The worker
	// checks protected Server activation and the current Relay generation.
	wrong = request
	wrong.Scope.ServerID = strings.Repeat("e", 32)
	if _, err := store.db.ExecContext(ctx, `UPDATE community_disclosure_authority SET server_id=? WHERE id=1`,
		wrong.Scope.ServerID); err != nil {
		t.Fatal(err)
	}
	bad, _ = json.Marshal(wrong)
	verify(bad, false)
	if _, err := store.db.ExecContext(ctx, `UPDATE community_disclosure_authority SET server_id=? WHERE id=1`,
		scope.ServerID); err != nil {
		t.Fatal(err)
	}
	wrong = request
	wrong.Scope.GenerationID = strings.Repeat("d", 64)
	if _, err := store.db.ExecContext(ctx, `UPDATE community_disclosure_authority SET generation_id=? WHERE id=1`,
		wrong.Scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	bad, _ = json.Marshal(wrong)
	verify(bad, false)
	if _, err := store.db.ExecContext(ctx, `UPDATE community_disclosure_authority SET generation_id=? WHERE id=1`,
		scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	// An actual authority change, including a direct writer, invalidates the
	// original head even if the caller retries the same nonce.
	if _, err := store.db.ExecContext(ctx, `INSERT INTO relay_admission_profile_bans
		(profile_id,banned,revision,changed_at_ms) VALUES(?,1,1,?)`, fixture.member.ProfileID,
		fixture.clock.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	verify(wire, false)
	if _, err := verifyCommunityDisclosureSnapshot(context.Background(), "", wire); err == nil {
		t.Fatal("empty database path accepted")
	}
}
