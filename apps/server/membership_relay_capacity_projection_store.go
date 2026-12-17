package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"pawtalk/server/internal/relaypolicy"
)

// This Relay capacity SQLite ledger has no Relay-admission caller yet.
// First schema creation requires an authenticated Host intent and exact F;
// S/C input still requires a qualified command. It never receives the Host
// record MAC key. SQLite cannot detect a
// rollback of its own complete file; the independent Host witness is required.
var errRelayCapacityProjection = errors.New("unqualified Relay capacity projection")
var errRelayCapacityProjectionAlreadyCommitted = errors.New("Relay capacity command already committed; refresh Host qualification")

const relayCapacityProjectionSchema = `CREATE TABLE main.relay_capacity_projection (
	id INTEGER PRIMARY KEY CHECK(id=1),
	schema_version INTEGER NOT NULL CHECK(schema_version=1),
	projection BLOB NOT NULL,
	command BLOB NOT NULL,
	command_revision INTEGER NOT NULL CHECK(command_revision>0 AND command_revision<=9007199254740991),
	command_digest TEXT NOT NULL
) STRICT`

type relayCapacityStoredProjection struct {
	projection []byte
	command    []byte
	revision   uint64
	digest     string
}

type relayCapacitySchemaState string

const (
	relayCapacitySchemaAbsent    relayCapacitySchemaState = "ABSENT"
	relayCapacitySchemaEmpty     relayCapacitySchemaState = "EMPTY"
	relayCapacitySchemaPopulated relayCapacitySchemaState = "POPULATED"
)

// readRelayCapacitySchemaStateWithFullF is a read-only prerequisite for the
// Host-controlled first schema transition. It observes F and schema existence
// in one SQLite snapshot. ABSENT is evidence about the current database only;
// it never proves that an earlier S/C table did not exist.
func (s *membershipStore) readRelayCapacitySchemaStateWithFullF(ctx context.Context,
	scope relaypolicy.FriendCodeScope) (relayHostAuthorityHead, relayCapacitySchemaState, error) {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil ||
		!relayCapacityProjectionSQLiteReady(ctx, s.db) {
		return relayHostAuthorityHead{}, "", errRelayCapacityProjection
	}
	authority := relayAuthorityDatabase{db: s.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	if !authority.valid() {
		return relayHostAuthorityHead{}, "", errRelayCapacityProjection
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return relayHostAuthorityHead{}, "", errors.Join(errRelayCapacityProjection, err)
	}
	defer tx.Rollback()
	f, err := authority.current(ctx, tx)
	if err != nil || !f.valid() {
		return relayHostAuthorityHead{}, "", errRelayCapacityProjection
	}
	state, _, err := readRelayCapacitySchemaSnapshotTx(ctx, tx)
	if err != nil {
		return relayHostAuthorityHead{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return relayHostAuthorityHead{}, "", errors.Join(errRelayCapacityProjection, err)
	}
	return f, state, nil
}

// The table shape, row and current F must be observed in the caller's single
// read transaction. An absent table is distinct from an empty qualified one.
func readRelayCapacitySchemaSnapshotTx(ctx context.Context, tx *sql.Tx) (relayCapacitySchemaState,
	relayCapacityStoredProjection, error) {
	var schemaType, schemaSQL string
	err := tx.QueryRowContext(ctx, `SELECT type,sql FROM main.sqlite_schema WHERE name='relay_capacity_projection'`).Scan(&schemaType, &schemaSQL)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", relayCapacityStoredProjection{}, errors.Join(errRelayCapacityProjection, err)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return relayCapacitySchemaAbsent, relayCapacityStoredProjection{}, nil
	}
	// SQLite omits the main. qualifier when storing CREATE TABLE text.
	if schemaType != "table" || schemaSQL != strings.Replace(relayCapacityProjectionSchema, "main.", "", 1) {
		return "", relayCapacityStoredProjection{}, errRelayCapacityProjection
	}
	stored, populated, err := readRelayCapacityProjectionTx(ctx, tx)
	if err != nil {
		return "", relayCapacityStoredProjection{}, err
	}
	if populated {
		return relayCapacitySchemaPopulated, stored, nil
	}
	return relayCapacitySchemaEmpty, relayCapacityStoredProjection{}, nil
}

func relayCapacityProjectionSQLiteReady(ctx context.Context, db *sql.DB) bool {
	if db == nil {
		return false
	}
	var synchronous, version int
	var journal string
	if db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous) != nil ||
		db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal) != nil ||
		!((journal == "wal" && synchronous >= 2) ||
			(journal == "delete" || journal == "truncate" || journal == "persist") && synchronous >= 3) ||
		db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil ||
		(version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion) {
		return false
	}
	return true
}

// createRelayCapacityProjectionTableWithFullF is the Server half of an explicit
// schema-only genesis. Its caller must first obtain a one-use Host permit that
// proves this installation never had S/C. Checking F in the same writer
// transaction prevents a stale permit from creating a table after an authority
// transition. This method neither verifies the Host permit nor opens Relay.
func (s *membershipStore) createRelayCapacityProjectionTableWithFullF(ctx context.Context,
	scope relaypolicy.FriendCodeScope, expectedF relayHostAuthorityHead) error {
	if s == nil || s.db == nil || !expectedF.valid() ||
		!relayCapacityProjectionSQLiteReady(ctx, s.db) {
		return errRelayCapacityProjection
	}
	authority := relayAuthorityDatabase{db: s.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	if !authority.valid() {
		return errRelayCapacityProjection
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.Join(errRelayCapacityProjection, err)
	}
	defer tx.Rollback()
	currentF, err := authority.current(ctx, tx)
	if err != nil || currentF != expectedF {
		return errRelayCapacityProjection
	}
	if _, err := tx.ExecContext(ctx, relayCapacityProjectionSchema); err != nil {
		return errors.Join(errRelayCapacityProjection, err)
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(errRelayCapacityProjection, err)
	}
	return nil
}

func readRelayCapacityProjectionTx(ctx context.Context, tx *sql.Tx) (relayCapacityStoredProjection, bool, error) {
	var result relayCapacityStoredProjection
	var revision int64
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_capacity_projection`).Scan(&count); err != nil || count > 1 {
		return result, false, errRelayCapacityProjection
	}
	if count == 0 {
		return result, false, nil
	}
	var schema int
	if err := tx.QueryRowContext(ctx, `SELECT schema_version,projection,command,command_revision,command_digest
		FROM main.relay_capacity_projection WHERE id=1`).Scan(&schema, &result.projection, &result.command, &revision, &result.digest); err != nil ||
		schema != 1 || revision <= 0 || revision > relayHostSafeInteger {
		return relayCapacityStoredProjection{}, false, errRelayCapacityProjection
	}
	command, err := decodeRelayCapacityCommand(result.command)
	projection, projectionErr := decodeRelayCapacityProjection(result.projection)
	if err != nil || projectionErr != nil || command.revision != uint64(revision) ||
		command.digest != result.digest || !relayCapacityProjectionMatchesCommand(projection, command.record) {
		return relayCapacityStoredProjection{}, false, errRelayCapacityProjection
	}
	result.revision = uint64(revision)
	return result, true, nil
}

func relayCapacityProjectionMatchesCommand(projection, command map[string]any) bool {
	for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration", "capacityRevision", "policyDigest"} {
		if relayCapacityString(projection, field) != relayCapacityString(command, field) {
			return false
		}
	}
	return true
}

// readRelayCapacityProjection rejects a missing table or row. It does not
// infer genesis from absence; only a separate Host-controlled initializer may.
func (s *membershipStore) readRelayCapacityProjection(ctx context.Context) (relayCapacityStoredProjection, error) {
	if s == nil || s.db == nil {
		return relayCapacityStoredProjection{}, errRelayCapacityProjection
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return relayCapacityStoredProjection{}, errors.Join(errRelayCapacityProjection, err)
	}
	defer tx.Rollback()
	state, exists, err := readRelayCapacityProjectionTx(ctx, tx)
	if err != nil || !exists {
		return relayCapacityStoredProjection{}, errRelayCapacityProjection
	}
	if err := tx.Commit(); err != nil {
		return relayCapacityStoredProjection{}, errors.Join(errRelayCapacityProjection, err)
	}
	return state, nil
}

// commitRelayCapacityProjection writes S and C high-water in one SQLite
// transaction. expectedProjection is the exact S snapshot qualified against
// Host before this call; a changed snapshot fails CAS. The empty expectation
// is allowed only for a separately authorized genesis. This method does not
// itself authenticate Host proof or open Relay. An exact duplicate returns a
// distinct already-committed result after CAS, never a new OPEN permission.
func (s *membershipStore) commitRelayCapacityProjection(ctx context.Context, rawProjection, rawCommand, expectedProjection []byte) error {
	return s.commitRelayCapacityProjectionChecked(ctx, rawProjection, rawCommand, expectedProjection, nil, relayHostAuthorityHead{})
}

// The managed OPEN path compares the exact full local F and S/C inside one
// SQLite writer transaction. A previous read of F before the Host exchange is
// insufficient because another authority writer may commit before this CAS.
func (s *membershipStore) commitRelayCapacityProjectionWithFullF(ctx context.Context,
	rawProjection, rawCommand, expectedProjection []byte, scope relaypolicy.FriendCodeScope,
	expectedF relayHostAuthorityHead) error {
	if s == nil || s.db == nil || !expectedF.valid() {
		return errRelayCapacityProjection
	}
	authority := relayAuthorityDatabase{db: s.db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
	if !authority.valid() {
		return errRelayCapacityProjection
	}
	return s.commitRelayCapacityProjectionChecked(ctx, rawProjection, rawCommand, expectedProjection, &authority, expectedF)
}

func (s *membershipStore) commitRelayCapacityProjectionChecked(ctx context.Context,
	rawProjection, rawCommand, expectedProjection []byte, authority *relayAuthorityDatabase,
	expectedF relayHostAuthorityHead) error {
	if s == nil || !relayCapacityProjectionSQLiteReady(ctx, s.db) {
		return errRelayCapacityProjection
	}
	projection, err := decodeRelayCapacityProjection(rawProjection)
	if err != nil {
		return errRelayCapacityProjection
	}
	command, err := decodeRelayCapacityCommand(rawCommand)
	if err != nil || !relayCapacityProjectionMatchesCommand(projection, command.record) {
		return errRelayCapacityProjection
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.Join(errRelayCapacityProjection, err)
	}
	defer tx.Rollback()
	if authority != nil {
		currentF, err := authority.current(ctx, tx)
		if err != nil || currentF != expectedF {
			return errRelayCapacityProjection
		}
	}
	current, exists, err := readRelayCapacityProjectionTx(ctx, tx)
	if err != nil {
		return err
	}
	if exists != (len(expectedProjection) != 0) || exists && !bytes.Equal(current.projection, expectedProjection) {
		return errRelayCapacityProjection
	}
	if exists && command.revision == current.revision && command.digest == current.digest &&
		bytes.Equal(rawProjection, current.projection) && bytes.Equal(rawCommand, current.command) {
		return errRelayCapacityProjectionAlreadyCommitted
	}
	if exists && command.revision <= current.revision {
		return errRelayCapacityProjection
	}
	newRevision, _ := strconv.ParseUint(relayCapacityString(projection, "capacityRevision"), 10, 64)
	if exists {
		prior, _ := decodeRelayCapacityProjection(current.projection)
		oldRevision, _ := strconv.ParseUint(relayCapacityString(prior, "capacityRevision"), 10, 64)
		for _, field := range []string{"hostAuthorityID", "authorityEpoch", "relayID", "relayGeneration"} {
			if relayCapacityString(projection, field) != relayCapacityString(prior, field) {
				return errRelayCapacityProjection
			}
		}
		if newRevision < oldRevision || newRevision > oldRevision+1 ||
			newRevision == oldRevision && !bytes.Equal(rawProjection, current.projection) {
			return errRelayCapacityProjection
		}
	} else if newRevision != 1 {
		return errRelayCapacityProjection
	}
	if exists {
		_, err = tx.ExecContext(ctx, `UPDATE main.relay_capacity_projection SET projection=?,command=?,command_revision=?,command_digest=? WHERE id=1`,
			rawProjection, rawCommand, int64(command.revision), command.digest)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO main.relay_capacity_projection(id,schema_version,projection,command,command_revision,command_digest)
			VALUES(1,1,?,?,?,?)`, rawProjection, rawCommand, int64(command.revision), command.digest)
	}
	if err != nil {
		return errors.Join(errRelayCapacityProjection, err)
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(errRelayCapacityProjection, err)
	}
	return nil
}
