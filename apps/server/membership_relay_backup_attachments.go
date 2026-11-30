package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

var errRelayAttachmentCheckpointInvalid = errors.New("invalid Relay attachment checkpoint")

type relayAttachmentCheckpointStore interface {
	// Enumerate the exact pinned generation directory, including any staging
	// or unknown names. The visitor must not perform file effects on this lease.
	scanRelayAttachmentCheckpoint(context.Context, relaypolicy.FriendCodeScope, func(string) error) error
}

type relayAttachmentCheckpointEntry struct {
	ID     string
	Size   int64
	SHA256 string
}

type relayAttachmentCheckpoint struct {
	relaySQLiteCheckpointRequest
	Files []relayAttachmentCheckpointEntry
	MAC   string
}

func (checkpoint relayAttachmentCheckpoint) mac(secret [32]byte) ([]byte, error) {
	request := checkpoint.relaySQLiteCheckpointRequest
	if !request.valid() {
		return nil, errRelayAttachmentCheckpointInvalid
	}
	manifest := sha256.New()
	previous := ""
	for _, entry := range checkpoint.Files {
		if entry.ID <= previous || !validHexID(entry.ID, 64) || !validHexID(entry.SHA256, 64) || entry.Size <= 0 {
			return nil, errRelayAttachmentCheckpointInvalid
		}
		frame, err := signatureFrame(entry.ID, strconv.FormatInt(entry.Size, 10), entry.SHA256)
		if err != nil {
			return nil, err
		}
		_, _ = manifest.Write(frame)
		previous = entry.ID
	}
	binding, head := request.Binding, request.Head
	return relayHostMAC(secret, "pawtalk-relay-attachment-checkpoint-v1", binding.Project, binding.RelayID, binding.Generation,
		binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest, request.OperationID,
		request.StateBinding, strconv.Itoa(len(checkpoint.Files)), hex.EncodeToString(manifest.Sum(nil)))
}

// produceAttachmentCheckpoint freezes the current attachment writer and copies
// individually verified ciphertext objects. The caller supplies trusted host
// metadata and a private staging root. This cannot combine independently timed
// component receipts or prove durable publication of their directory entries.
func (mailbox *relayAttachmentMailbox) produceAttachmentCheckpoint(ctx context.Context, staging *os.Root,
	request relaySQLiteCheckpointRequest) (relayAttachmentCheckpoint, error) {
	var zero relayAttachmentCheckpoint
	if mailbox == nil || mailbox.gate == nil || staging == nil || !request.valid() ||
		!filepath.IsAbs(staging.Name()) || filepath.Clean(staging.Name()) != staging.Name() {
		return zero, errRelayAttachmentCheckpointInvalid
	}
	store, ok := mailbox.files.(relayAttachmentCheckpointStore)
	if !ok || !mailbox.files.matchesAttachmentScope(mailbox.gate.authority.scope) {
		return zero, errRelayAttachmentCheckpointInvalid
	}
	unlock, err := mailbox.holdAttachmentCheckpointEffects(ctx)
	if err != nil {
		return zero, err
	}
	defer unlock()
	gate := mailbox.gate
	held, observed, release, err := gate.holdCurrent(ctx)
	if err != nil {
		return zero, err
	}
	defer release()
	if observed.binding != request.Binding || observed.head != request.Head {
		return zero, errRelayAttachmentCheckpointInvalid
	}
	return mailbox.stageAttachmentCheckpoint(held, observed, store, staging, request)
}

func (mailbox *relayAttachmentMailbox) holdAttachmentCheckpointEffects(ctx context.Context) (func(), error) {
	// Ordinary uploads and cleanup already hold one object stripe before the
	// room fence. Take all stripes first so an in-flight effect can finish its
	// writer transaction and new effects cannot begin through this mailbox.
	acquired := 0
	unlock := func() {
		for index := acquired - 1; index >= 0; index-- {
			<-mailbox.effects[index]
		}
	}
	for _, stripe := range mailbox.effects {
		select {
		case stripe <- struct{}{}:
			acquired++
		case <-ctx.Done():
			unlock()
			return nil, ctx.Err()
		}
	}
	return unlock, nil
}

// The caller holds all attachment stripes and the authenticated room fence.
func (mailbox *relayAttachmentMailbox) stageAttachmentCheckpoint(held context.Context, observed verifiedRelayHostObservation,
	store relayAttachmentCheckpointStore, staging *os.Root, request relaySQLiteCheckpointRequest) (relayAttachmentCheckpoint, error) {
	var zero relayAttachmentCheckpoint
	gate := mailbox.gate
	scope := gate.authority.scope
	var manifest []relayAttachmentCheckpointEntry
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		manifest, err = readRelayAttachmentCheckpointManifest(ctx, tx, scope, mailbox.limits, false)
		return err
	}); err != nil {
		return zero, err
	}
	if err := matchRelayAttachmentCheckpointNames(manifest, func(visit func(string) error) error {
		return store.scanRelayAttachmentCheckpoint(held, scope, visit)
	}); err != nil {
		return zero, err
	}
	leaf := "attachments-" + request.OperationID
	if err := staging.Mkdir(leaf, 0700); err != nil {
		return zero, err
	}
	operation, err := staging.OpenRoot(leaf)
	if err != nil {
		_ = staging.Remove(leaf)
		return zero, err
	}
	complete, created := false, 0
	defer func() {
		if !complete {
			for _, entry := range manifest[:created] {
				_ = operation.Remove(entry.ID)
			}
		}
		_ = operation.Close()
		if !complete {
			_ = staging.Remove(leaf)
		}
	}()
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return zero, err
	}
	for _, entry := range manifest {
		file, err := operation.OpenFile(entry.ID, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return zero, err
		}
		created++
		reservation := entry.reservation(scope)
		err = mailbox.files.readRelayAttachment(held, reservation, func(reader io.Reader) error {
			// Hash the bytes written too, rather than relying only on the store's
			// initial verification of its pinned file descriptor.
			if err := checkRelayAttachmentBytes(held, reservation, reader, file); err != nil {
				return err
			}
			return file.Sync()
		})
		if err := errors.Join(err, file.Close()); err != nil {
			return zero, err
		}
	}
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observed)
	}); err != nil {
		return zero, err
	}
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return zero, err
	}
	checkpoint := relayAttachmentCheckpoint{relaySQLiteCheckpointRequest: request, Files: manifest}
	proof, err := checkpoint.mac(gate.secret)
	if err != nil {
		return zero, err
	}
	if held.Err() != nil || !gate.runtime.matchesHostObservation(gate.project, observed.head, observed) {
		return zero, errRelayHostObservationDenied
	}
	checkpoint.MAC = hex.EncodeToString(proof)
	complete = true
	return checkpoint, nil
}

// Recovery has already compared retained tombstones with the checkpoint. Its
// second pass only needs live rows, including any unexpected unfinished ones.
func readRelayAttachmentCheckpointManifest(ctx context.Context, tx *sql.Tx, scope relaypolicy.FriendCodeScope,
	limits relaypolicy.AttachmentLimits, recovering bool) ([]relayAttachmentCheckpointEntry, error) {
	query := `SELECT a.object_id,a.ciphertext_bytes,a.ciphertext_digest,a.state,p.committed_bytes FROM main.relay_attachments a`
	if recovering {
		query += ` INDEXED BY relay_attachments_expiry`
	}
	query += ` LEFT JOIN main.relay_attachment_upload_progress p USING (relay_id,generation_id,object_id)
		WHERE a.relay_id=? AND a.generation_id=?`
	args := []any{scope.RelayID, scope.GenerationID}
	if recovering {
		query += ` AND a.state != ` + strconv.Itoa(int(relaypolicy.AttachmentReleased)) + ` ORDER BY a.expires_at_ms,a.object_id LIMIT ?`
		args = append(args, limits.MaxRetainedReservations+1)
	} else {
		query += ` ORDER BY a.object_id`
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []relayAttachmentCheckpointEntry
	var count, total int64
	for rows.Next() {
		var id, digest []byte
		var size int64
		var state relaypolicy.AttachmentState
		var progress sql.NullInt64
		if err := rows.Scan(&id, &size, &digest, &state, &progress); err != nil {
			return nil, err
		}
		count++
		if count > limits.MaxRetainedReservations || len(id) != 32 || len(digest) != 32 || [32]byte(id) == [32]byte{} || size <= 0 ||
			(progress.Valid && (progress.Int64 <= 0 || progress.Int64 > size)) {
			return nil, errRelayAttachmentCheckpointInvalid
		}
		if state == relaypolicy.AttachmentReleased {
			continue
		}
		if state != relaypolicy.AttachmentPublished || size > limits.MaxAttachmentBytes || size > limits.MaxReservedBytes-total ||
			int64(len(entries)) >= limits.MaxReservations || (progress.Valid && progress.Int64 != size) {
			return nil, errRelayAttachmentCheckpointInvalid
		}
		total += size
		entries = append(entries, relayAttachmentCheckpointEntry{ID: hex.EncodeToString(id), Size: size, SHA256: hex.EncodeToString(digest)})
	}
	return entries, rows.Err()
}

func (entry relayAttachmentCheckpointEntry) reservation(scope relaypolicy.FriendCodeScope) relayAttachmentReservation {
	id, _ := hex.DecodeString(entry.ID)
	digest, _ := hex.DecodeString(entry.SHA256)
	return relayAttachmentReservation{scope: scope, id: [32]byte(id), size: entry.Size, digest: [32]byte(digest)}
}

func scanRelayAttachmentCheckpointNames(ctx context.Context, directory *os.File, visit func(string) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := directory.Readdirnames(64)
		for _, name := range names {
			if err := visit(name); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func matchRelayAttachmentCheckpointNames(entries []relayAttachmentCheckpointEntry, scan func(func(string) error) error) error {
	remaining := make(map[string]bool, len(entries))
	for _, entry := range entries {
		remaining[entry.ID] = true
	}
	if err := scan(func(name string) error {
		if !remaining[name] {
			return errRelayAttachmentCheckpointInvalid
		}
		delete(remaining, name)
		return nil
	}); err != nil {
		return err
	}
	if len(remaining) != 0 {
		return errRelayAttachmentCheckpointInvalid
	}
	return nil
}

// Verify an authenticated proof and exact staged entries. A later archive
// writer still has to verify the bytes it consumes and anchor the aggregate.
func verifyRelayAttachmentCheckpoint(ctx context.Context, staging *os.Root, request relaySQLiteCheckpointRequest,
	checkpoint relayAttachmentCheckpoint, secret [32]byte) error {
	if staging == nil || checkpoint.relaySQLiteCheckpointRequest != request || !validHexID(checkpoint.MAC, 64) {
		return errRelayAttachmentCheckpointInvalid
	}
	proof, err := checkpoint.mac(secret)
	actual, _ := hex.DecodeString(checkpoint.MAC)
	if err != nil || !hmac.Equal(proof, actual) {
		return errRelayAttachmentCheckpointInvalid
	}
	operation, err := staging.OpenRoot("attachments-" + request.OperationID)
	if err != nil {
		return err
	}
	defer operation.Close()
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return err
	}
	return verifyRelayAttachmentEntries(ctx, operation, checkpoint.Files)
}

func verifyRelayAttachmentEntries(ctx context.Context, operation *os.Root, entries []relayAttachmentCheckpointEntry) error {
	directory, err := operation.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := matchRelayAttachmentCheckpointNames(entries, func(visit func(string) error) error {
		return scanRelayAttachmentCheckpointNames(ctx, directory, visit)
	}); err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := operation.Lstat(entry.ID)
		if err != nil || !info.Mode().IsRegular() || info.Size() != entry.Size {
			return errRelayAttachmentCheckpointInvalid
		}
		file, err := operation.Open(entry.ID)
		if err != nil {
			return err
		}
		opened, err := file.Stat()
		if err != nil || !os.SameFile(info, opened) {
			_ = file.Close()
			return errRelayAttachmentCheckpointInvalid
		}
		err = verifyRelayAttachment(ctx, file, entry.reservation(relaypolicy.FriendCodeScope{}))
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
	}
	return ctx.Err()
}
