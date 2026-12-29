package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"pawtalk/server/internal/relaypolicy"
)

const relayWipeReceiptTable = "relay_wipe_receipt"

var errRelayWipe = errors.New("exact Relay wipe could not be verified")

func reportStandaloneRelayWipeProtocol() error {
	_, err := fmt.Fprintln(os.Stdout, "pawtalk-relay-wipe-v1")
	return err
}

type relayWipeInput struct {
	Binding   relayHostBinding       `json:"binding"`
	Head      relayHostAuthorityHead `json:"head"`
	Operation string                 `json:"operation"`
	Nonce     string                 `json:"nonce"`
	Key       string                 `json:"key"`
}

func relayWipeMAC(input relayWipeInput, secret [32]byte, action string) ([]byte, error) {
	binding := input.Binding
	return relayHostMAC(secret, "pawtalk-relay-wipe-"+action+"-v1", binding.Project, binding.RelayID, binding.Generation,
		binding.RuntimeID, input.Nonce, input.Operation, strconv.FormatInt(input.Head.Revision, 10), input.Head.Operation, input.Head.Digest)
}

func runStandaloneRelayWipeWorker() error {
	ctx, stop := standaloneOneShotWorkerContext()
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return runRelayWipeWorker(ctx, stateDir(), os.Stdin, os.Stdout)
}

func runRelayWipeWorker(ctx context.Context, dataDir string, reader io.Reader, writer io.Writer) error {
	wire := relayResetWorkerPipe{input: bufio.NewReaderSize(reader, relayResetWorkerLimit+1), output: writer}
	raw, err := wire.read(ctx)
	if err != nil {
		return err
	}
	var input relayWipeInput
	if json.Unmarshal(raw, &input) != nil || !input.Binding.valid() || !input.Head.valid() || input.Head.Revision >= relayHostSafeInteger ||
		!validHexID(input.Operation, 64) || input.Operation == input.Head.Operation || !validHexID(input.Nonce, 64) || !validHexID(input.Key, 64) {
		return errRelayWipe
	}
	canonical, err := json.Marshal(input)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errRelayWipe
	}
	key, err := hex.DecodeString(input.Key)
	if err != nil || [32]byte(key) == ([32]byte{}) {
		return errRelayWipe
	}
	secret := [32]byte(key)
	clear(key)
	defer clear(secret[:])
	input.Key = ""
	lease, err := acquireRelayPayloadLease(dataDir)
	if err != nil {
		return err
	}
	defer lease.close()
	path := filepath.Join(dataDir, membershipDatabaseFile)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errRelayWipe
	}
	identity, ok := info.Sys().(*syscall.Stat_t)
	if !ok || identity.Nlink != 1 {
		return errRelayWipe
	}
	// An interrupted authorized SQLite write can leave a hot journal. Let
	// SQLite recover its own regular files under the exclusive room lease.
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		side, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !side.Mode().IsRegular() {
			return errRelayWipe
		}
		stat, ok := side.Sys().(*syscall.Stat_t)
		if !ok || stat.Nlink != 1 || stat.Dev != identity.Dev || stat.Uid != identity.Uid {
			return errRelayWipe
		}
	}
	challenge, err := relayWipeMAC(input, secret, "ready")
	if err != nil {
		return err
	}
	if err := wire.write(ctx, relayResetWorkerFrame{Operation: "ready", MAC: hex.EncodeToString(challenge)}); err != nil {
		return err
	}
	permit, err := relayWipeMAC(input, secret, "permit")
	if err != nil {
		return err
	}
	frame, err := wire.read(ctx)
	if err != nil {
		return err
	}
	expected, err := json.Marshal(relayResetWorkerFrame{Operation: "permit", MAC: hex.EncodeToString(permit)})
	if err != nil || !hmac.Equal(frame, expected) || ctx.Err() != nil {
		return errRelayWipe
	}
	db, err := openMigrationImportDatabase(path)
	if err != nil {
		return err
	}
	defer db.Close()
	store := &membershipStore{db: db, now: time.Now}
	authority := startupRelayAuthority(store, input.Binding)
	if err := wipeRelayLedger(ctx, authority, input); err != nil {
		return err
	}
	if err := wipeRelayRetiredPayload(ctx, lease, authority.scope); err != nil {
		return err
	}
	complete, err := relayWipeMAC(input, secret, "complete")
	if err != nil {
		return err
	}
	return wire.write(ctx, relayResetWorkerFrame{Operation: "complete", MAC: hex.EncodeToString(complete)})
}

func wipeRelayLedger(ctx context.Context, authority relayAuthorityDatabase, input relayWipeInput) error {
	invalidateCommunityDisclosure(authority.db)
	tx, err := authority.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil ||
		(version != membershipSchemaVersion && version != protectedDataSchemaVersion && version != protectedStandaloneSchemaVersion) {
		return errRelayWipe
	}
	if err := verifyRelayResetWriteBoundary(ctx, tx); err != nil {
		return err
	}
	if err := verifyRelayWriteBoundary(ctx, tx, []string{relayWipeReceiptTable, "relay_server_authority"}, true); err != nil {
		return err
	}
	if err := requireRelayResetScopeRows(ctx, tx, authority.scope); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS main.relay_wipe_receipt (
		relay_id TEXT NOT NULL, generation_id TEXT NOT NULL, operation TEXT NOT NULL,
		previous_revision INTEGER NOT NULL, previous_operation TEXT NOT NULL, previous_digest TEXT NOT NULL,
		PRIMARY KEY(relay_id,generation_id)
	) STRICT, WITHOUT ROWID`); err != nil {
		return err
	}
	var recorded relayWipeInput
	scope := authority.scope
	err = tx.QueryRowContext(ctx, `SELECT relay_id,generation_id,operation,previous_revision,previous_operation,previous_digest
		FROM main.relay_wipe_receipt WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).
		Scan(&recorded.Binding.RelayID, &recorded.Binding.Generation,
			&recorded.Operation, &recorded.Head.Revision, &recorded.Head.Operation, &recorded.Head.Digest)
	// This deliberately cannot be validated as an ordinary authority digest.
	// Even if the former ledger was empty, the old SQLite head cannot reopen.
	sealed := sha256.Sum256([]byte("pawtalk-relay-wiped-v1:" + input.Operation + ":" + input.Head.Digest))
	disabledDigest := hex.EncodeToString(sealed[:])
	if err == nil {
		if recorded.Operation != input.Operation || recorded.Head != input.Head ||
			recorded.Binding.RelayID != scope.RelayID || recorded.Binding.Generation != scope.GenerationID {
			return errRelayWipe
		}
		var exact bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_server_authority
			WHERE id=1 AND relay_id=? AND generation_id=? AND revision=? AND operation=? AND digest=?)`, scope.RelayID,
			scope.GenerationID, input.Head.Revision+1, input.Operation, disabledDigest).Scan(&exact); err != nil || !exact {
			return errRelayWipe
		}
		return requireEmptyRelayWipeLedger(ctx, tx)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	head, err := authority.current(ctx, tx)
	if err != nil || head != input.Head {
		return errRelayWipe
	}
	for _, table := range relayResetTables {
		if table == "relay_server_authority" {
			continue
		}
		present, err := relayResetTableExists(ctx, tx, table)
		if err != nil {
			return err
		}
		if present {
			if _, err := tx.ExecContext(ctx, "DELETE FROM main."+table); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE main.relay_server_authority SET revision=?,operation=?,digest=? WHERE id=1`,
		input.Head.Revision+1, input.Operation, disabledDigest); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO main.relay_wipe_receipt VALUES(?,?,?,?,?,?)`,
		scope.RelayID, scope.GenerationID, input.Operation, input.Head.Revision, input.Head.Operation, input.Head.Digest); err != nil {
		return err
	}
	return tx.Commit()
}

func requireEmptyRelayWipeLedger(ctx context.Context, tx *sql.Tx) error {
	for _, table := range relayResetTables {
		if table == "relay_server_authority" {
			continue
		}
		present, err := relayResetTableExists(ctx, tx, table)
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		var rows bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main."+table+")").Scan(&rows); err != nil || rows {
			return errRelayWipe
		}
	}
	return nil
}

func wipeRelayRetiredPayload(ctx context.Context, lease *relayPayloadLease, scope relaypolicy.FriendCodeScope) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	name, err := relayPayloadScopeName(scope)
	if err != nil || lease.data == nil || lease.liveScope != "" || ctx.Err() != nil {
		return errRelayWipe
	}
	if err := lease.preparePayloadRoot(); err != nil {
		return err
	}
	generation, err := lease.openScopeRoot(name)
	if err != nil {
		return err
	}
	defer generation.Close()
	active, retired, err := relayPayloadScopeState(generation)
	if err != nil {
		return err
	}
	if active {
		err = generation.Rename("active", "retired")
	} else if !retired {
		err = ensureRelayPayloadDir(generation, "retired")
	}
	if err != nil {
		return err
	}
	if err := syncRelayPayloadDir(generation, "."); err != nil {
		return err
	}
	payload, err := openRelayPayloadRoot(generation, "retired")
	if err != nil {
		return err
	}
	defer payload.Close()
	if err := requireRelayPayloadNames(payload, "broker", "attachments"); err != nil {
		return err
	}
	info, err := generation.Stat(".")
	if err != nil {
		return err
	}
	device, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errRelayWipe
	}
	dataMount, err := wipePayloadMount(int(lease.lock.Fd()), ".")
	if err != nil {
		return err
	}
	root, err := payload.Open(".")
	if err != nil {
		return err
	}
	defer root.Close()
	if err := verifyWipePayloadTree(ctx, payload, int(root.Fd()), ".", device.Dev, dataMount); err != nil {
		return err
	}
	for _, namespace := range []string{"broker", "attachments"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := payload.RemoveAll(namespace); err != nil {
			return err
		}
		if err := syncRelayPayloadDir(payload, "."); err != nil {
			return err
		}
	}
	return requireRelayPayloadNames(payload, "", "")
}

// Directory handles root the traversal. Refuse symlinks, external mounted
// devices, multiply linked files and special objects before unlinking either
// namespace. The exact room process is already stopped and the lease held.
func wipePayloadMount(root int, path string) (uint64, error) {
	var info unix.Statx_t
	if err := unix.Statx(root, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_MNT_ID, &info); err != nil ||
		info.Mask&unix.STATX_MNT_ID == 0 {
		return 0, errRelayWipe
	}
	return info.Mnt_id, nil
}

func verifyWipePayloadTree(ctx context.Context, root *os.Root, rootFD int, path string, device, mount uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := root.Lstat(path)
	if err != nil {
		return err
	}
	actual, ok := info.Sys().(*syscall.Stat_t)
	actualMount, err := wipePayloadMount(rootFD, path)
	if !ok || actual.Dev != device || err != nil || actualMount != mount {
		return errRelayWipe
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() || actual.Nlink != 1 {
			return errRelayWipe
		}
		return nil
	}
	directory, err := root.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	for {
		names, err := directory.Readdirnames(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, name := range names {
			if err := verifyWipePayloadTree(ctx, root, rootFD, filepath.Join(path, name), device, mount); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}
