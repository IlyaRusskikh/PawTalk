package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const relaySQLiteCheckpointFile = "membership.sqlite"

var errRelaySQLiteCheckpointInvalid = errors.New("invalid Relay SQLite checkpoint")

type relaySQLiteCheckpointRequest struct {
	Binding      relayHostBinding
	Head         relayHostAuthorityHead
	OperationID  string
	StateBinding string
}

func (request relaySQLiteCheckpointRequest) valid() bool {
	return request.Binding.valid() && request.Head.valid() && validHexID(request.StateBinding, 64) &&
		validHexID(request.OperationID, 32) && request.OperationID != strings.Repeat("0", 32)
}

type relaySQLiteCheckpoint struct {
	relaySQLiteCheckpointRequest
	Size   int64
	SHA256 string
	MAC    string
}

func (checkpoint relaySQLiteCheckpoint) mac(secret [32]byte) ([]byte, error) {
	binding, head := checkpoint.Binding, checkpoint.Head
	return relayHostMAC(secret, "pawtalk-relay-sqlite-checkpoint-v1", binding.Project, binding.RelayID, binding.Generation,
		binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest, checkpoint.OperationID,
		checkpoint.StateBinding, strconv.FormatInt(checkpoint.Size, 10), checkpoint.SHA256)
}

// produceSQLiteCheckpoint stages one component with the live writer/effect
// fence held. The private staging root and operation metadata must come from
// the trusted host. StateBinding is the host's asserted installed digest;
// the Server authenticates the assertion in this proof without reopening
// installed state. Sync covers the file bytes. The staging directory entry
// has no power-loss guarantee. Broker and attachments require separate proof
// before a final checkpoint can authorize export.
func (gate *relayAuthorityGate) produceSQLiteCheckpoint(ctx context.Context, staging *os.Root,
	request relaySQLiteCheckpointRequest) (relaySQLiteCheckpoint, error) {
	var zero relaySQLiteCheckpoint
	if staging == nil || !request.valid() || !filepath.IsAbs(staging.Name()) || filepath.Clean(staging.Name()) != staging.Name() {
		return zero, errRelaySQLiteCheckpointInvalid
	}
	held, observed, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return zero, err
	}
	defer release()
	if observed.binding != request.Binding || observed.head != request.Head {
		return zero, errRelaySQLiteCheckpointInvalid
	}
	return gate.stageSQLiteCheckpoint(held, observed, staging, request)
}

// The caller keeps the single authenticated room fence until all outputs
// from its operation have been staged and checked.
func (gate *relayAuthorityGate) stageSQLiteCheckpoint(held context.Context, observed verifiedRelayHostObservation,
	staging *os.Root, request relaySQLiteCheckpointRequest) (relaySQLiteCheckpoint, error) {
	var zero relaySQLiteCheckpoint
	// An operation always gets a fresh private subdirectory. A reused ID never
	// overwrites an earlier candidate or enters an existing caller-owned path.
	if err := staging.Mkdir(request.OperationID, 0700); err != nil {
		return zero, err
	}
	operation, err := staging.OpenRoot(request.OperationID)
	if err != nil {
		_ = staging.Remove(request.OperationID)
		return zero, err
	}
	complete := false
	defer func() {
		if !complete {
			_ = operation.Remove(relaySQLiteCheckpointFile)
		}
		_ = operation.Close()
		if !complete {
			_ = staging.Remove(request.OperationID)
		}
	}()
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return zero, err
	}
	path := filepath.Join(operation.Name(), relaySQLiteCheckpointFile)
	if _, err := operation.Lstat(relaySQLiteCheckpointFile); !errors.Is(err, os.ErrNotExist) {
		return zero, errRelaySQLiteCheckpointInvalid
	}
	if _, err := gate.authority.db.ExecContext(held, "VACUUM INTO ?", path); err != nil {
		return zero, err
	}
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return zero, err
	}
	file, err := openRegularRelaySQLiteCheckpoint(operation, os.O_RDWR)
	if err != nil {
		return zero, err
	}
	defer file.Close()
	if err := file.Sync(); err != nil {
		return zero, err
	}
	if err := checkRelaySQLiteCheckpointFile(operation, file); err != nil {
		return zero, err
	}
	// Open the standalone copy without WAL or filesystem writes and recompute
	// its full authority projection. Comparing its stored marker alone would
	// allow a copied marker to accompany different grants or revocations.
	if err := verifyRelaySQLiteCheckpointHead(held, path, gate.authority, observed.head); err != nil {
		return zero, err
	}
	size, sha, err := digestRelaySQLiteCheckpoint(held, file)
	if err != nil {
		return zero, err
	}
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observed)
	}); err != nil {
		return zero, err
	}
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return zero, err
	}
	if err := checkRelaySQLiteCheckpointFile(operation, file); err != nil {
		return zero, err
	}
	if !gate.runtime.matchesHostObservation(gate.project, observed.head, observed) || held.Err() != nil {
		return zero, errRelayHostObservationDenied
	}
	checkpoint := relaySQLiteCheckpoint{relaySQLiteCheckpointRequest: request, Size: size, SHA256: sha}
	proof, err := checkpoint.mac(gate.secret)
	if err != nil {
		return zero, err
	}
	checkpoint.MAC = hex.EncodeToString(proof)
	complete = true
	return checkpoint, nil
}

func checkRelaySQLiteCheckpointDirectory(root *os.Root) error {
	resolved, err := filepath.EvalSymlinks(root.Name())
	if err != nil || resolved != root.Name() {
		return errRelaySQLiteCheckpointInvalid
	}
	visible, err := os.Lstat(resolved)
	if err != nil {
		return err
	}
	pinned, err := root.Stat(".")
	if err != nil || !visible.IsDir() || !os.SameFile(visible, pinned) {
		return errRelaySQLiteCheckpointInvalid
	}
	return nil
}

func openRegularRelaySQLiteCheckpoint(root *os.Root, flags int) (*os.File, error) {
	return openRegularRelayCheckpointFile(root, relaySQLiteCheckpointFile, flags)
}

func openRegularRelayCheckpointFile(root *os.Root, name string, flags int) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return nil, errRelaySQLiteCheckpointInvalid
	}
	file, err := root.OpenFile(name, flags, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, errRelaySQLiteCheckpointInvalid
	}
	return file, nil
}

func checkRelaySQLiteCheckpointFile(root *os.Root, file *os.File) error {
	info, err := root.Lstat(relaySQLiteCheckpointFile)
	if err != nil || !info.Mode().IsRegular() {
		return errRelaySQLiteCheckpointInvalid
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return errRelaySQLiteCheckpointInvalid
	}
	return nil
}

func verifyRelaySQLiteCheckpointHead(ctx context.Context, path string, authority relayAuthorityDatabase,
	head relayHostAuthorityHead) error {
	db, err := openExistingMembershipDatabase(path, url.Values{"mode": {"ro"}, "immutable": {"1"}})
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	copyAuthority := authority
	copyAuthority.db = db
	current, err := copyAuthority.current(ctx, tx)
	if err != nil {
		return err
	}
	if head != current {
		return errRelayServerAuthorityMismatch
	}
	return tx.Commit()
}

func digestRelaySQLiteCheckpoint(ctx context.Context, file *os.File) (int64, string, error) {
	info, err := file.Stat()
	if err != nil || info.Size() <= 0 {
		return 0, "", errRelaySQLiteCheckpointInvalid
	}
	hash := sha256.New()
	buffer := make([]byte, 64*1024)
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		n, err := file.Read(buffer)
		size += int64(n)
		if size > info.Size() {
			return 0, "", errRelaySQLiteCheckpointInvalid
		}
		_, _ = hash.Write(buffer[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, "", err
		}
	}
	if size != info.Size() {
		return 0, "", errRelaySQLiteCheckpointInvalid
	}
	return size, hex.EncodeToString(hash.Sum(nil)), nil
}

// verifyRelaySQLiteCheckpoint checks an exact outstanding operation and
// authenticated bytes. A future consumer must also verify the bytes it copies.
func verifyRelaySQLiteCheckpoint(ctx context.Context, staging *os.Root, expected relaySQLiteCheckpointRequest,
	checkpoint relaySQLiteCheckpoint, secret [32]byte) error {
	if staging == nil || !expected.valid() || expected != checkpoint.relaySQLiteCheckpointRequest || checkpoint.Size <= 0 ||
		!validHexID(checkpoint.SHA256, 64) || !validHexID(checkpoint.MAC, 64) {
		return errRelaySQLiteCheckpointInvalid
	}
	proof, err := checkpoint.mac(secret)
	actual, _ := hex.DecodeString(checkpoint.MAC)
	if err != nil || !hmac.Equal(proof, actual) {
		return errRelaySQLiteCheckpointInvalid
	}
	operation, err := staging.OpenRoot(expected.OperationID)
	if err != nil {
		return err
	}
	defer operation.Close()
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return err
	}
	file, err := openRegularRelaySQLiteCheckpoint(operation, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || info.Size() != checkpoint.Size {
		return errRelaySQLiteCheckpointInvalid
	}
	size, digest, err := digestRelaySQLiteCheckpoint(ctx, file)
	if err != nil {
		return err
	}
	if size != checkpoint.Size || digest != checkpoint.SHA256 {
		return errRelaySQLiteCheckpointInvalid
	}
	return checkRelaySQLiteCheckpointFile(operation, file)
}
