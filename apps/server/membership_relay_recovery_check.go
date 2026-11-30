package main

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayRecoveredMembershipMismatch = errors.New("recovered membership does not match the retired Relay checkpoint")

func verifyRecoveredRelayRoom(ctx context.Context, dataDir, checkpoint string, scope relaypolicy.FriendCodeScope,
	head relayHostAuthorityHead, checkpointDigest string, manifest io.Reader,
) error {
	restored := filepath.Join(dataDir, membershipDatabaseFile)
	return verifyRecoveredRelayPayload(ctx, dataDir, scope, manifest, func(entries []relayAttachmentCheckpointEntry) error {
		return verifyRecoveredRelayRoomMembership(ctx, restored, checkpoint, scope, head, checkpointDigest, entries)
	})
}

// The inventory comes from a previously verified Relay archive. Require the
// same exact ordering and encoding on all recovery platforms.
func readRecoveredRelayAttachmentManifest(input io.Reader) ([]relayAttachmentCheckpointEntry, error) {
	const limit = relayCheckpointWireFrameLimit
	if input == nil {
		return nil, errRelayAttachmentCheckpointInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	var entries []relayAttachmentCheckpointEntry
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &entries) != nil || entries == nil {
		return nil, errRelayAttachmentCheckpointInvalid
	}
	canonical, err := json.Marshal(entries)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errRelayAttachmentCheckpointInvalid
	}
	previous := ""
	for _, entry := range entries {
		if entry.ID <= previous || !validHexID(entry.ID, 64) || !validHexID(entry.SHA256, 64) ||
			entry.Size <= 0 || entry.Size > relayHostSafeInteger {
			return nil, errRelayAttachmentCheckpointInvalid
		}
		previous = entry.ID
	}
	return entries, nil
}

func verifyRecoveredRelayRoomMembership(ctx context.Context, restored, checkpoint string, scope relaypolicy.FriendCodeScope,
	head relayHostAuthorityHead, checkpointDigest string, entries []relayAttachmentCheckpointEntry,
) error {
	if err := verifyRecoveredRelayMembership(ctx, restored, checkpoint, scope, head, checkpointDigest); err != nil {
		return err
	}
	return compareRecoveredAttachmentLedger(ctx, restored, scope, entries)
}

func compareRecoveredAttachmentLedger(ctx context.Context, restored string, scope relaypolicy.FriendCodeScope,
	entries []relayAttachmentCheckpointEntry,
) error {
	limits := relaypolicy.AttachmentLimits{MaxReservations: int64(len(entries)), MaxRetainedReservations: int64(len(entries))}
	for _, entry := range entries {
		if entry.Size > relayHostSafeInteger-limits.MaxReservedBytes {
			return errRelayAttachmentCheckpointInvalid
		}
		limits.MaxReservedBytes += entry.Size
		limits.MaxAttachmentBytes = max(limits.MaxAttachmentBytes, entry.Size)
	}
	db, err := openExistingMembershipDatabase(restored, url.Values{
		"mode": {"ro"}, "immutable": {"1"}, "_pragma": {"trusted_schema(OFF)"},
	})
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := readRelayAttachmentCheckpointManifest(ctx, tx, scope, limits, true)
	if err != nil {
		return err
	}
	slices.SortFunc(current, func(a, b relayAttachmentCheckpointEntry) int { return cmp.Compare(a.ID, b.ID) })
	if !slices.Equal(current, entries) {
		return errRelayAttachmentCheckpointInvalid
	}
	return tx.Commit()
}

// The stopped Community volume can be newer than the Relay capture. Compare
// the logical shared database, leaving both copies untouched when they differ.
// Physical page layout and SQLite's query planner statistics do not grant trust.
func verifyRecoveredRelayMembership(ctx context.Context, restored, checkpoint string, scope relaypolicy.FriendCodeScope,
	head relayHostAuthorityHead, checkpointDigest string,
) error {
	if !head.valid() || !validHexID(checkpointDigest, 64) {
		return errRelayRecoveredMembershipMismatch
	}
	for _, path := range []string{restored, checkpoint} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return errRelayRecoveredMembershipMismatch
		}
		for _, suffix := range []string{"-journal", "-wal", "-shm"} {
			if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
				return errRelayRecoveredMembershipMismatch
			}
		}
	}
	file, err := os.Open(checkpoint)
	if err != nil {
		return err
	}
	_, digest, err := digestRelaySQLiteCheckpoint(ctx, file)
	closeErr := file.Close()
	if err != nil || closeErr != nil || digest != checkpointDigest {
		return errors.Join(errRelayRecoveredMembershipMismatch, err, closeErr)
	}
	open := func(path string) (*sql.DB, error) {
		return openExistingMembershipDatabase(path, url.Values{
			"mode": {"ro"}, "immutable": {"1"}, "_pragma": {"trusted_schema(OFF)"},
		})
	}
	left, err := open(restored)
	if err != nil {
		return err
	}
	defer left.Close()
	right, err := open(checkpoint)
	if err != nil {
		return err
	}
	defer right.Close()
	schemaVersion := 0
	for _, db := range []*sql.DB{left, right} {
		var version int
		if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil ||
			(version != membershipSchemaVersion && version != protectedStandaloneSchemaVersion) ||
			(schemaVersion != 0 && version != schemaVersion) {
			return errRelayRecoveredMembershipMismatch
		}
		schemaVersion = version
		var check string
		if err := db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&check); err != nil || check != "ok" {
			return errRelayRecoveredMembershipMismatch
		}
		authority := relayAuthorityDatabase{db: db, scope: scope, maxRows: relayStartupMaxAuthorityRows}
		current, err := authority.readStartupHead(ctx)
		if err != nil || current != head {
			return errRelayRecoveredMembershipMismatch
		}
	}
	const schema = `SELECT type,name,tbl_name,sql FROM sqlite_schema
		WHERE name NOT GLOB 'sqlite_stat*' ORDER BY type COLLATE BINARY,name COLLATE BINARY`
	if err := compareRecoveredMembershipRows(ctx, left, right, schema); err != nil {
		return fmt.Errorf("membership schema: %w", err)
	}
	tables, err := recoveredMembershipNames(ctx, left,
		`SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_stat*' ORDER BY name COLLATE BINARY`)
	if err != nil {
		return err
	}
	quote := func(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }
	for _, table := range tables {
		columns, err := recoveredMembershipNames(ctx, left, `SELECT name FROM pragma_table_xinfo(?) WHERE hidden != 1 ORDER BY cid`, table)
		if err != nil || len(columns) == 0 {
			return errRelayRecoveredMembershipMismatch
		}
		var selections, order []string
		for i, name := range columns {
			column := quote(name)
			// SQLite considers equal INTEGER and REAL values equivalent for
			// sorting. Preserve both storage type and binary text collation.
			selections = append(selections, "typeof("+column+")", "+"+column)
			order = append(order, fmt.Sprintf("%d,%d COLLATE BINARY", 2*i+1, 2*i+2))
		}
		query := `SELECT ` + strings.Join(selections, ",") + ` FROM ` + quote(table)
		if err := compareRecoveredMembershipRows(ctx, left, right, query+` ORDER BY `+strings.Join(order, ",")); err != nil {
			return fmt.Errorf("membership table %q: %w", table, err)
		}
		// Retention and migration use implicit row order for these tables.
		// VACUUM may remove rowid gaps, so compare the sequences they observe.
		var rowOrder string
		switch table {
		case "protected_messages":
			rowOrder = ` WHERE rowid>0 ORDER BY rowid`
		case "protected_text_revisions":
			rowOrder = ` ORDER BY rowid`
		}
		if rowOrder != "" {
			if err := compareRecoveredMembershipRows(ctx, left, right, query+rowOrder); err != nil {
				return fmt.Errorf("membership table %q row order: %w", table, err)
			}
		}
	}
	return nil
}

func recoveredMembershipNames(ctx context.Context, db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func compareRecoveredMembershipRows(ctx context.Context, left, right *sql.DB, query string) error {
	a, err := left.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := right.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer b.Close()
	columns, err := a.Columns()
	if err != nil {
		return err
	}
	av, bv := make([]any, len(columns)), make([]any, len(columns))
	ap, bp := make([]any, len(columns)), make([]any, len(columns))
	for i := range columns {
		ap[i], bp[i] = &av[i], &bv[i]
	}
	for {
		an, bn := a.Next(), b.Next()
		if err := errors.Join(a.Err(), b.Err()); err != nil {
			return err
		}
		if !an || !bn {
			if an != bn {
				return errRelayRecoveredMembershipMismatch
			}
			return nil
		}
		if err := errors.Join(a.Scan(ap...), b.Scan(bp...)); err != nil {
			return err
		}
		if !reflect.DeepEqual(av, bv) {
			return errRelayRecoveredMembershipMismatch
		}
	}
}
