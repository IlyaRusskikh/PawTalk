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
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

const relayBrokerCheckpointFile = "broker.snapshot"

var errRelayAggregateCheckpointInvalid = errors.New("invalid aggregate Relay checkpoint")

// This is a capability of the actual live mailbox broker. An adapter must
// freeze the exact generation, including autonomous retention and any async
// mutations, before returning the lease. This contract does not select or
// implement a JetStream adapter.
type relayBrokerCheckpointProvider interface {
	freezeRelayBrokerCheckpoint(context.Context, relaySQLiteCheckpointRequest) (relayFrozenBrokerCheckpoint, error)
}

type relayFrozenBrokerCheckpoint interface {
	// Any loss of the continuous freeze permanently invalidates this lease.
	requireCurrent(context.Context) error
	writeSnapshot(context.Context, io.Writer) error
	// Validate the snapshot format, exact generation, and full logical queue
	// against the read-only SQLite ledger. The adapter must reject ambiguous
	// publication or cleanup, including extra or missing broker messages.
	verifySnapshot(context.Context, *sql.Tx, io.Reader) error
	// Stop or resume this exact lease synchronously even if the caller's
	// checkpoint context expired. Report any loss of continuity detected
	// before releasing the lease. The adapter owns a bounded recovery path.
	close() error
}

// Final capture needs a distinct retirement path. A failed final publication
// may already be durable on the host, so an ordinary close that resumes the
// broker is insufficient. This capability grants no production admission.
type relayFinalBrokerCheckpointProvider interface {
	freezeFinalRelayBrokerCheckpoint(context.Context, relaySQLiteCheckpointRequest) (relayFinalFrozenBrokerCheckpoint, error)
}

type relayFinalFrozenBrokerCheckpoint interface {
	relayFrozenBrokerCheckpoint
	// If close fails, it must leave work fenced until retire completes.
	// Retire the exact generation's active writer without resuming its work,
	// including after deadline expiry or a failed close. This must be bounded.
	retire() error
}

type relayAggregateCheckpoint struct {
	relaySQLiteCheckpointRequest
	SQLite      relaySQLiteCheckpoint
	Attachments relayAttachmentCheckpoint
	BrokerSize  int64
	BrokerSHA   string
	MAC         string
}

func (checkpoint relayAggregateCheckpoint) mac(secret [32]byte) ([]byte, error) {
	request := checkpoint.relaySQLiteCheckpointRequest
	if !request.valid() || checkpoint.SQLite.relaySQLiteCheckpointRequest != request ||
		checkpoint.Attachments.relaySQLiteCheckpointRequest != request || checkpoint.BrokerSize <= 0 ||
		!validHexID(checkpoint.SQLite.MAC, 64) || !validHexID(checkpoint.Attachments.MAC, 64) ||
		!validHexID(checkpoint.BrokerSHA, 64) {
		return nil, errRelayAggregateCheckpointInvalid
	}
	binding, head := request.Binding, request.Head
	return relayHostMAC(secret, "pawtalk-relay-aggregate-checkpoint-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest,
		request.OperationID, request.StateBinding, checkpoint.SQLite.MAC, checkpoint.Attachments.MAC,
		strconv.FormatInt(checkpoint.BrokerSize, 10), checkpoint.BrokerSHA)
}

// Produce all components under one continuous authenticated freeze. There is
// no entry accepting previously produced component receipts. The result is
// staged evidence only, without a persisted independent final checkpoint or
// a policy allowing publication, restore, or managed export.
func (mailbox relayDeviceMailbox) produceAggregateRelayCheckpoint(ctx context.Context, staging *os.Root,
	request relaySQLiteCheckpointRequest, maxBrokerBytes int64) (relayAggregateCheckpoint, error) {
	return mailbox.captureAggregateRelayCheckpoint(ctx, staging, request, maxBrokerBytes, nil)
}

// The trusted supervisor must hold its separate pause and prove that it has
// durably invalidated any final checkpoint before returning success. Keep the
// application and broker fenced through the complete callback. A timeout or
// ambiguous response retires this runtime while the fences are still held.
// The callback must honor its context and must not reenter the fenced writer.
type confirmRelayCheckpointRelease func(context.Context, relayAggregateCheckpoint, func() error) error

// Created only after the room effect fence and frozen broker are held. A
// retained checkpoint callback may use this token while waiting for the
// authenticated Host release; it cannot outlive that capture or cross runtimes.
type relayCheckpointPauseToken struct {
	binding relayHostBinding
	active  atomic.Bool
	current func() error
}

func (token *relayCheckpointPauseToken) require(binding relayHostBinding) error {
	if token == nil || !token.active.Load() || binding != token.binding || token.current == nil {
		return errRelayHostObservationDenied
	}
	return token.current()
}

// These results are internal to the qualified native checkpoint exchange.
// Ambiguous errors still retire the broker, without producing a witness.
var (
	errRelayCheckpointTerminalRequested = errors.New("native Relay checkpoint requested terminal retirement")
	errRelayCheckpointTerminalRetired   = errors.New("native Relay checkpoint broker retirement confirmed")
)

func (mailbox relayDeviceMailbox) captureAggregateRelayCheckpoint(ctx context.Context, staging *os.Root,
	request relaySQLiteCheckpointRequest, maxBrokerBytes int64, confirmRelease confirmRelayCheckpointRelease,
) (result relayAggregateCheckpoint, resultErr error) {
	var zero relayAggregateCheckpoint
	provider, capable := mailbox.broker.(relayBrokerCheckpointProvider)
	finalProvider, finalCapable := mailbox.broker.(relayFinalBrokerCheckpointProvider)
	if !capable || mailbox.gate == nil || mailbox.gate.runtime == nil || mailbox.attachments == nil || mailbox.attachments.gate != mailbox.gate ||
		staging == nil || !request.valid() || maxBrokerBytes <= 0 || maxBrokerBytes > relayHostSafeInteger ||
		!filepath.IsAbs(staging.Name()) || filepath.Clean(staging.Name()) != staging.Name() || (confirmRelease != nil && !finalCapable) {
		return zero, errRelayAggregateCheckpointInvalid
	}
	gate, attachments := mailbox.gate, mailbox.attachments
	store, ok := attachments.files.(relayAttachmentCheckpointStore)
	if !ok || !attachments.files.matchesAttachmentScope(gate.authority.scope) {
		return zero, errRelayAggregateCheckpointInvalid
	}
	unlock, err := attachments.holdAttachmentCheckpointEffects(ctx)
	if err != nil {
		return zero, err
	}
	defer unlock()
	held, observed, release, err := gate.holdCheckpointCurrent(ctx)
	if err != nil {
		return zero, err
	}
	defer release()
	if observed.binding != request.Binding || observed.head != request.Head {
		return zero, errRelayAggregateCheckpointInvalid
	}
	// The outer wire check can race a resume before this effect fence is held.
	// Recheck the actual intake mode under the same fence that blocks resume
	// throughout a retained checkpoint. The installed Compose path requires
	// intake control; legacy direct capture fixtures have no such control.
	if confirmRelease != nil && gate.intakeControl != nil && gate.pausedIngress != gate.intakeControl {
		return zero, errRelayAggregateCheckpointInvalid
	}
	var frozen relayFrozenBrokerCheckpoint
	var final relayFinalFrozenBrokerCheckpoint
	if confirmRelease == nil {
		frozen, err = provider.freezeRelayBrokerCheckpoint(held, request)
	} else {
		final, err = finalProvider.freezeFinalRelayBrokerCheckpoint(held, request)
		frozen = final
	}
	closed := false
	if frozen != nil {
		defer func() {
			if closed {
				return
			}
			if final != nil {
				gate.runtime.stopFenced()
				if err := final.retire(); err != nil {
					resultErr = errors.Join(resultErr, err)
				}
			} else {
				_ = frozen.close()
			}
		}()
	}
	if err != nil {
		return zero, err
	}
	if frozen == nil {
		return zero, errRelayAggregateCheckpointInvalid
	}
	if err := frozen.requireCurrent(held); err != nil {
		return zero, err
	}
	leaf := "checkpoint-" + request.OperationID
	if err := staging.Mkdir(leaf, 0700); err != nil {
		return zero, err
	}
	operation, err := staging.OpenRoot(leaf)
	if err != nil {
		_ = staging.Remove(leaf)
		return zero, err
	}
	checkpoint := relayAggregateCheckpoint{relaySQLiteCheckpointRequest: request}
	complete := false
	defer func() {
		if !complete {
			removeRelayAggregateCheckpointFiles(operation, checkpoint)
		}
		_ = operation.Close()
		if !complete {
			_ = staging.Remove(leaf)
		}
	}()
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return zero, err
	}
	checkpoint.SQLite, err = gate.stageSQLiteCheckpoint(held, observed, operation, request)
	if err != nil {
		return zero, err
	}
	checkpoint.Attachments, err = attachments.stageAttachmentCheckpoint(held, observed, store, operation, request)
	if err != nil {
		return zero, err
	}
	checkpoint.BrokerSize, checkpoint.BrokerSHA, err = stageRelayBrokerCheckpoint(held, operation, frozen, maxBrokerBytes)
	if err != nil {
		return zero, err
	}
	if err := checkRelayBrokerCheckpointLedger(held, operation, checkpoint, frozen, gate, attachments); err != nil {
		return zero, err
	}
	if err := gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		return gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observed)
	}); err != nil {
		return zero, err
	}
	proof, err := checkpoint.mac(gate.secret)
	if err != nil {
		return zero, err
	}
	if err := held.Err(); err != nil {
		return zero, err
	}
	if err := frozen.requireCurrent(held); err != nil {
		return zero, err
	}
	checkpoint.MAC = hex.EncodeToString(proof)
	if confirmRelease != nil {
		pause := &relayCheckpointPauseToken{binding: observed.binding}
		pause.current = func() error {
			if held.Err() != nil || !gate.runtime.matchesHostObservation(gate.project, observed.head, observed) {
				return errRelayHostObservationDenied
			}
			if err := final.requireCurrent(held); err != nil {
				return err
			}
			return held.Err()
		}
		pause.active.Store(true)
		defer pause.active.Store(false)
		requireCurrent := func() error { return pause.require(request.Binding) }
		if err := requireCurrent(); err != nil {
			return zero, err
		}
		if err := confirmRelease(held, checkpoint, requireCurrent); err == errRelayCheckpointTerminalRequested {
			if err := requireCurrent(); err != nil {
				return zero, err
			}
			gate.runtime.stopFenced()
			closed = true
			if err := final.retire(); err != nil {
				return zero, err
			}
			if err := held.Err(); err != nil {
				return zero, err
			}
			return zero, errRelayCheckpointTerminalRetired
		} else if err != nil {
			return zero, err
		}
		if err := requireCurrent(); err != nil {
			return zero, err
		}
	} else {
		closed = true
	}
	if err := frozen.close(); err != nil {
		return zero, err
	}
	closed = true
	if !gate.runtime.matchesHostObservation(gate.project, observed.head, observed) || held.Err() != nil {
		return zero, errRelayHostObservationDenied
	}
	complete = true
	return checkpoint, nil
}

func (gate *relayAuthorityGate) holdCheckpointCurrent(ctx context.Context) (context.Context, verifiedRelayHostObservation, func(), error) {
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		wait := time.NewTicker(5 * time.Millisecond)
		defer wait.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil, verifiedRelayHostObservation{}, nil, ctx.Err()
			case <-wait.C:
				if fence.TryLock() {
					return gate.holdCurrentFenced(ctx, fence.Unlock)
				}
			}
		}
	}
	return gate.holdCurrentFenced(ctx, fence.Unlock)
}

func removeRelayAggregateCheckpointFiles(operation *os.Root, checkpoint relayAggregateCheckpoint) {
	id := checkpoint.OperationID
	_ = operation.Remove(relayBrokerCheckpointFile)
	_ = operation.Remove(filepath.Join(id, relaySQLiteCheckpointFile))
	_ = operation.Remove(id)
	attachments := "attachments-" + id
	for _, entry := range checkpoint.Attachments.Files {
		_ = operation.Remove(filepath.Join(attachments, entry.ID))
	}
	_ = operation.Remove(attachments)
}

type relayBrokerCheckpointWriter struct {
	ctx  context.Context
	dst  io.Writer
	left int64
	err  error
}

func (writer *relayBrokerCheckpointWriter) Write(data []byte) (int, error) {
	if writer.err != nil {
		return 0, writer.err
	}
	if err := writer.ctx.Err(); err != nil {
		writer.err = err
		return 0, err
	}
	if int64(len(data)) > writer.left {
		writer.err = errRelayAggregateCheckpointInvalid
		return 0, writer.err
	}
	n, err := writer.dst.Write(data)
	writer.left -= int64(n)
	writer.err = err
	return n, err
}

func stageRelayBrokerCheckpoint(ctx context.Context, operation *os.Root, frozen relayFrozenBrokerCheckpoint, max int64) (int64, string, error) {
	file, err := operation.OpenFile(relayBrokerCheckpointFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, "", err
	}
	digest := sha256.New()
	writer := &relayBrokerCheckpointWriter{ctx: ctx, dst: io.MultiWriter(file, digest), left: max}
	err = frozen.writeSnapshot(ctx, writer)
	if err := errors.Join(err, writer.err, ctx.Err()); err != nil {
		_ = file.Close()
		return 0, "", err
	}
	if writer.left == max {
		_ = file.Close()
		return 0, "", errRelayAggregateCheckpointInvalid
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return 0, "", err
	}
	return max - writer.left, hex.EncodeToString(digest.Sum(nil)), nil
}

func checkRelayBrokerCheckpointLedger(ctx context.Context, operation *os.Root, checkpoint relayAggregateCheckpoint,
	frozen relayFrozenBrokerCheckpoint, gate *relayAuthorityGate, attachments *relayAttachmentMailbox) error {
	db, err := openExistingMembershipDatabase(filepath.Join(operation.Name(), checkpoint.OperationID, relaySQLiteCheckpointFile),
		url.Values{"mode": {"ro"}, "immutable": {"1"}})
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	manifest, err := readRelayAttachmentCheckpointManifest(ctx, tx, gate.authority.scope, attachments.limits, false)
	if err != nil {
		return err
	}
	if !slices.Equal(manifest, checkpoint.Attachments.Files) {
		return errRelayAggregateCheckpointInvalid
	}
	file, err := openRegularRelayCheckpointFile(operation, relayBrokerCheckpointFile, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := frozen.verifySnapshot(ctx, tx, file); err != nil {
		return err
	}
	return tx.Commit()
}

func verifyAggregateRelayCheckpoint(ctx context.Context, staging *os.Root, request relaySQLiteCheckpointRequest,
	checkpoint relayAggregateCheckpoint, secret [32]byte, maxBrokerBytes int64) error {
	if staging == nil || request != checkpoint.relaySQLiteCheckpointRequest || !validHexID(checkpoint.MAC, 64) ||
		maxBrokerBytes <= 0 || maxBrokerBytes > relayHostSafeInteger || checkpoint.BrokerSize > maxBrokerBytes {
		return errRelayAggregateCheckpointInvalid
	}
	proof, err := checkpoint.mac(secret)
	actual, _ := hex.DecodeString(checkpoint.MAC)
	if err != nil || !hmac.Equal(proof, actual) {
		return errRelayAggregateCheckpointInvalid
	}
	operation, err := staging.OpenRoot("checkpoint-" + request.OperationID)
	if err != nil {
		return err
	}
	defer operation.Close()
	if err := checkRelaySQLiteCheckpointDirectory(operation); err != nil {
		return err
	}
	directory, err := operation.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	entries := []relayAttachmentCheckpointEntry{{ID: request.OperationID}, {ID: "attachments-" + request.OperationID}, {ID: relayBrokerCheckpointFile}}
	if err := matchRelayAttachmentCheckpointNames(entries, func(visit func(string) error) error {
		return scanRelayAttachmentCheckpointNames(ctx, directory, visit)
	}); err != nil {
		return err
	}
	if err := verifyRelaySQLiteCheckpoint(ctx, operation, request, checkpoint.SQLite, secret); err != nil {
		return err
	}
	if err := verifyRelayAttachmentCheckpoint(ctx, operation, request, checkpoint.Attachments, secret); err != nil {
		return err
	}
	file, err := openRegularRelayCheckpointFile(operation, relayBrokerCheckpointFile, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || info.Size() != checkpoint.BrokerSize {
		return errRelayAggregateCheckpointInvalid
	}
	size, digest, err := digestRelaySQLiteCheckpoint(ctx, file)
	if err != nil {
		return err
	}
	if size != checkpoint.BrokerSize || digest != checkpoint.BrokerSHA {
		return errRelayAggregateCheckpointInvalid
	}
	return nil
}
