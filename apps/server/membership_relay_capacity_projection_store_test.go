package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

// Test fixtures may initialize an isolated S/C table without a Host permit.
// The production binary only exposes the full-F transactional genesis path.
func (s *membershipStore) createRelayCapacityProjectionTable(ctx context.Context) error {
	if s == nil || !relayCapacityProjectionSQLiteReady(ctx, s.db) {
		return errRelayCapacityProjection
	}
	_, err := s.db.ExecContext(ctx, relayCapacityProjectionSchema)
	if err != nil {
		return errors.Join(errRelayCapacityProjection, err)
	}
	return nil
}

func TestProtectedRuntimeWriterOpensWithDurableSQLiteMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "standalone.sqlite")
	if err := initializeProtectedStandalone(path); err != nil {
		t.Fatal(err)
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var mode string
	var synchronous int
	if err := db.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(t.Context(), "PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatal(err)
	}
	if mode != "delete" || synchronous != 3 || !relayCapacityProjectionSQLiteReady(t.Context(), db) {
		t.Fatalf("protected runtime writer opened without durable SQLite mode: %s/%d", mode, synchronous)
	}
}

func TestRelayCapacitySchemaGenesisRequiresExactCurrentF(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	for _, setting := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`} {
		if _, err := store.db.ExecContext(t.Context(), setting); err != nil {
			t.Fatal(err)
		}
	}
	foreign := fixture.initial
	foreign.Digest = strings.Repeat("f", 64)
	if err := store.createRelayCapacityProjectionTableWithFullF(t.Context(), fixture.scope, foreign); err == nil {
		t.Fatal("created capacity schema from a stale F head")
	}
	if err := store.createRelayCapacityProjectionTableWithFullF(t.Context(), relaypolicy.FriendCodeScope{
		RelayID: strings.Repeat("e", 64), GenerationID: fixture.scope.GenerationID,
	}, fixture.initial); err == nil {
		t.Fatal("created capacity schema for a foreign Relay")
	}
	var count int
	if err := store.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_master
		WHERE type='table' AND name='relay_capacity_projection'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("denied schema genesis left a table: %v, count %d", err, count)
	}
	if err := store.createRelayCapacityProjectionTableWithFullF(t.Context(), fixture.scope, fixture.initial); err != nil {
		t.Fatalf("exact F schema genesis failed: %v", err)
	}
	if err := store.createRelayCapacityProjectionTableWithFullF(t.Context(), fixture.scope, fixture.initial); err == nil {
		t.Fatal("recreated an existing capacity schema")
	}
	if err := store.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM relay_capacity_projection`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("schema-only genesis wrote capacity authority: %v, count %d", err, count)
	}
}

func TestRelayCapacitySchemaSnapshotDistinguishesAbsenceFromEmptyTable(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	store := fixture.runtime.store
	for _, setting := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`} {
		if _, err := store.db.ExecContext(t.Context(), setting); err != nil {
			t.Fatal(err)
		}
	}
	read := func(want relayCapacitySchemaState) {
		t.Helper()
		f, state, err := store.readRelayCapacitySchemaStateWithFullF(t.Context(), fixture.scope)
		if err != nil || f != fixture.initial || state != want {
			t.Fatalf("schema snapshot: F=%+v state=%q error=%v, want F=%+v state=%q",
				f, state, err, fixture.initial, want)
		}
	}
	read(relayCapacitySchemaAbsent)
	if err := store.createRelayCapacityProjectionTableWithFullF(t.Context(), fixture.scope, fixture.initial); err != nil {
		t.Fatal(err)
	}
	read(relayCapacitySchemaEmpty)
	if _, err := store.db.ExecContext(t.Context(), `DROP TABLE relay_capacity_projection`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), `CREATE TABLE relay_capacity_projection (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.readRelayCapacitySchemaStateWithFullF(t.Context(), fixture.scope); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("accepted foreign empty capacity schema: %v", err)
	}
}

func testRelayCapacityProjectionStore(t *testing.T) (*membershipStore, string, []byte, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "standalone.sqlite")
	if err := initializeProtectedStandalone(path); err != nil {
		t.Fatal(err)
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	store := &membershipStore{db: db}
	t.Cleanup(func() { _ = store.db.Close() })
	if _, err := db.ExecContext(t.Context(), `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err != nil {
		t.Fatal(err)
	}
	key, policy, head, witness, command, expected := testRelayCapacityCommandFixture(t)
	commandRaw, _ := json.Marshal(command)
	_, projectionRaw, err := verifyRelayCapacityCommandOffline(commandRaw, policy, head, witness, key, expected)
	if err != nil {
		t.Fatal(err)
	}
	return store, path, projectionRaw, commandRaw
}

func testNextRelayCapacityCommand(t *testing.T, raw []byte, revision string, operation string) []byte {
	t.Helper()
	command, err := decodeRelayCapacityCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	command.record["commandRevision"] = revision
	command.record["operationID"] = operation
	command.record["desiredState"] = "DRAIN"
	result, _ := json.Marshal(command.record)
	return result
}

func TestRelayCapacityProjectionStoreReopenAndRollback(t *testing.T) {
	store, path, projection, command := testRelayCapacityProjectionStore(t)
	if _, err := store.readRelayCapacityProjection(t.Context()); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("missing S/C did not fail closed: %v", err)
	}
	if err := store.commitRelayCapacityProjection(t.Context(), projection, command, nil); err != nil {
		t.Fatalf("genesis S/C commit: %v", err)
	}
	if err := store.commitRelayCapacityProjection(t.Context(), projection, command, nil); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("duplicate with stale genesis expectation was accepted: %v", err)
	}
	if err := store.commitRelayCapacityProjection(t.Context(), projection, command, projection); !errors.Is(err, errRelayCapacityProjectionAlreadyCommitted) {
		t.Fatalf("exact duplicate did not require fresh qualification: %v", err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	store.db = db
	if _, err := db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	state, err := store.readRelayCapacityProjection(t.Context())
	if err != nil || !bytes.Equal(state.projection, projection) || !bytes.Equal(state.command, command) {
		t.Fatalf("reopened S/C changed: %v", err)
	}
	if err := store.createRelayCapacityProjectionTable(t.Context()); err == nil {
		t.Fatal("existing S/C table was silently recreated")
	}
	next := testNextRelayCapacityCommand(t, command, "8", strings.Repeat("a", 64))
	if err := store.commitRelayCapacityProjection(t.Context(), projection, next, projection); err != nil {
		t.Fatalf("next command high-water: %v", err)
	}
	if err := store.commitRelayCapacityProjection(t.Context(), projection, command, projection); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("older command replay accepted: %v", err)
	}
	changed := testNextRelayCapacityCommand(t, command, "8", strings.Repeat("b", 64))
	if err := store.commitRelayCapacityProjection(t.Context(), projection, changed, projection); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("same-revision different command accepted: %v", err)
	}
	foreign := append([]byte(nil), projection...)
	foreign[0] = ' '
	if err := store.commitRelayCapacityProjection(t.Context(), projection, testNextRelayCapacityCommand(t, next, "9", strings.Repeat("c", 64)), foreign); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("stale qualification snapshot accepted: %v", err)
	}
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `UPDATE main.relay_capacity_projection SET command_digest=? WHERE id=1`, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.readRelayCapacityProjection(t.Context()); err != nil {
		t.Fatalf("rolled-back partial SQLite transaction changed S/C: %v", err)
	}
	if _, err := store.db.ExecContext(t.Context(), `UPDATE main.relay_capacity_projection SET command_digest=? WHERE id=1`, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.readRelayCapacityProjection(t.Context()); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("corrupt committed digest accepted: %v", err)
	}
}

func TestRelayCapacityProjectionStoreConcurrentHighWater(t *testing.T) {
	store, _, projection, command := testRelayCapacityProjectionStore(t)
	if err := store.commitRelayCapacityProjection(t.Context(), projection, command, nil); err != nil {
		t.Fatal(err)
	}
	first := testNextRelayCapacityCommand(t, command, "8", strings.Repeat("a", 64))
	second := testNextRelayCapacityCommand(t, command, "8", strings.Repeat("b", 64))
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, candidate := range [][]byte{first, second} {
		wg.Add(1)
		go func(raw []byte) {
			defer wg.Done()
			<-start
			results <- store.commitRelayCapacityProjection(context.Background(), projection, raw, projection)
		}(candidate)
	}
	close(start)
	wg.Wait()
	close(results)
	successes, conflicts := 0, 0
	for err := range results {
		if err == nil {
			successes++
		} else if errors.Is(err, errRelayCapacityProjection) {
			conflicts++
		} else {
			t.Fatalf("unexpected concurrent write error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent same-revision commands: %d successes, %d conflicts", successes, conflicts)
	}
	state, err := store.readRelayCapacityProjection(t.Context())
	if err != nil || state.revision != 8 || (!bytes.Equal(state.command, first) && !bytes.Equal(state.command, second)) {
		t.Fatalf("concurrent high-water result: %v", err)
	}
}

func TestRelayCapacityProjectionStoreRejectsWeakDurabilityMode(t *testing.T) {
	store, _, projection, command := testRelayCapacityProjectionStore(t)
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA synchronous=NORMAL`); err != nil {
		t.Fatal(err)
	}
	if err := store.commitRelayCapacityProjection(t.Context(), projection, command, nil); !errors.Is(err, errRelayCapacityProjection) {
		t.Fatalf("weak SQLite durability mode accepted: %v", err)
	}
	if _, err := store.db.ExecContext(t.Context(), `PRAGMA synchronous=FULL`); err != nil {
		t.Fatal(err)
	}
	if err := store.commitRelayCapacityProjection(t.Context(), projection, command, nil); err != nil {
		t.Fatalf("restored WAL+FULL mode rejected: %v", err)
	}
}
