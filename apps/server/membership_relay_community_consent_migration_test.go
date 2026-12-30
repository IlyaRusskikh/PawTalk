//go:build linux || windows

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCommunityDisclosureConsentMigrationRequiresHostPrepareAndRejectsRollback(t *testing.T) {
	for _, denyPrepare := range []bool{false, true} {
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
		for _, trigger := range communityDisclosureExpectedTriggers[len(communityDisclosureExpectedTriggers)-3:] {
			if _, err := tx.ExecContext(ctx, `DROP TRIGGER main.`+trigger.name); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE main.community_disclosure_consents`); err != nil {
			t.Fatal(err)
		}
		legacyDigest, err := communityDisclosureAuthorityDigestBeforeConsent(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		legacy := relayCommunityAuthorityHead{Sequence: 1, OperationID: strings.Repeat("a", 64), AuthorityDigest: legacyDigest}
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.community_disclosure_authority
			(id,project,server_id,cutover_digest,relay_id,generation_id,sequence,operation_id,authority_digest,mutation_serial)
			VALUES(1,?,?,?,?,?,?,?,?,0)`, scope.Project, scope.ServerID, scope.CutoverDigest,
			scope.RelayID, scope.GenerationID, legacy.Sequence, legacy.OperationID, legacy.AuthorityDigest); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		var databaseSeq int
		var databaseName, databasePath string
		if err := store.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(&databaseSeq, &databaseName, &databasePath); err != nil || databasePath == "" {
			t.Fatalf("fixture database path unavailable: %v", err)
		}
		verification, err := json.Marshal(communityDisclosureVerifyRequest{Scope: scope, Head: legacy,
			Nonce: strings.Repeat("f", 64)})
		if err != nil {
			t.Fatal(err)
		}
		if receipt, err := verifyCommunityDisclosureLegacySnapshot(ctx, databasePath, verification); err != nil || receipt.Schema != 2 {
			t.Fatalf("legacy Host predecessor unavailable: %+v %v", receipt, err)
		}
		if _, err := verifyCommunityDisclosureSnapshot(ctx, databasePath, verification); err == nil {
			t.Fatal("normal Host verifier accepted legacy projection")
		}
		var secret [32]byte
		secret[0] = 9
		var actions []string
		migrationID := strings.Repeat("d", 64)
		client := communityDisclosureHostRuntimeClient{scope: scope, runtimeID: strings.Repeat("b", 32),
			secret: secret, clock: time.Now}
		client.exchange = func(_ context.Context, wire []byte) ([]byte, error) {
			var envelope struct {
				Request relayCommunityHostRequest `json:"request"`
			}
			if json.Unmarshal(wire, &envelope) != nil || envelope.Request.Scope != scope {
				return nil, errors.New("bad Host request")
			}
			request := envelope.Request
			if request.Action == "beginMigration" && (request.Head == nil || *request.Head != legacy ||
				request.OperationID != migrationID) {
				return nil, errors.New("wrong migration begin")
			}
			if request.Action == "prepare" {
				if request.Predecessor == nil || *request.Predecessor != legacy || request.NextSequence == nil ||
					*request.NextSequence != 2 || request.OperationID != migrationID {
					return nil, errors.New("wrong migration intent")
				}
				if denyPrepare {
					return nil, errors.New("Host refused operator migration")
				}
			}
			if request.Action == "finalize" && (request.Successor == nil || request.Successor.Sequence != 2 ||
				request.Successor.OperationID != migrationID) {
				return nil, errors.New("wrong migration successor")
			}
			mac, err := request.mac(secret, true)
			if err != nil {
				return nil, err
			}
			actions = append(actions, request.Action)
			return json.Marshal(relayCommunityHostResponse{Schema: 2, Action: request.Action,
				Nonce: request.Nonce, MAC: hex.EncodeToString(mac)})
		}
		closeGuard, err := migrateCommunityDisclosureConsentUnderHost(ctx, store.db, scope, migrationID, client)
		if denyPrepare {
			if err == nil || closeGuard != nil {
				t.Fatal("Host refusal opened disclosure")
			}
			var tableCount int
			if err := store.db.QueryRowContext(ctx, `SELECT count(*) FROM main.sqlite_master WHERE type='table' AND name='community_disclosure_consents'`).Scan(&tableCount); err != nil || tableCount != 0 {
				t.Fatalf("Host refusal changed schema: count=%d err=%v", tableCount, err)
			}
			continue
		}
		if err != nil || closeGuard == nil {
			t.Fatalf("Host migration failed: %v", err)
		}
		if err := closeGuard(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyCommunityDisclosureLegacySnapshot(ctx, databasePath, verification); err == nil {
			t.Fatal("legacy Host verifier accepted migrated projection")
		}
		if strings.Join(actions, ",") != "beginMigration,prepare,finalize,endRuntime,beginRuntime,endRuntime" {
			t.Fatalf("unexpected Host migration: %v", actions)
		}
		if _, err := migrateCommunityDisclosureConsentUnderHost(ctx, store.db, scope, migrationID, client); err == nil {
			t.Fatal("one-use migration replay succeeded")
		}
		// A restored predecessor cannot acquire the guarded new schema as a valid Host head.
		tx, err = store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE main.community_disclosure_authority
			SET sequence=?,operation_id=?,authority_digest=? WHERE id=1`, legacy.Sequence, legacy.OperationID, legacy.AuthorityDigest); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, err := openCommunityDisclosureGuard(ctx, store.db, scope, client); err == nil {
			t.Fatal("restored predecessor reopened disclosure")
		}
	}
}
