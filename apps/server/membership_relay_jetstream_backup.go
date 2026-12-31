package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

const (
	embeddedRelaySnapshotMagic           = "PTRLYJS1"
	embeddedRelaySnapshotV2Magic         = "PTRLYJS2"
	embeddedRelaySnapshotChunk           = 32 << 10
	embeddedRelaySnapshotWindow          = 256 << 10
	embeddedRelaySnapshotDescriptorLimit = 256 << 10
)

type embeddedRelaySnapshotDescriptor struct {
	Request relaySQLiteCheckpointRequest
	Stream  natsserver.JSApiStreamRestoreRequest
}

type embeddedRelaySnapshotLease struct {
	broker             *embeddedRelayBroker
	scope              relaypolicy.FriendCodeScope
	request            relaySQLiteCheckpointRequest
	active             bool
	final              bool
	sourceConfig       jetstream.StreamConfig
	sourceConfigV2     jetstream.StreamConfig
	sourceDescriptorV2 embeddedRelaySnapshotDescriptorV2
	descriptor         embeddedRelaySnapshotDescriptor
	payloadOffset      int64
	snapshotSize       int64
	snapshotDigest     []byte
}

var (
	_ relayBrokerCheckpointProvider      = (*embeddedRelayBroker)(nil)
	_ relayFinalBrokerCheckpointProvider = (*embeddedRelayBroker)(nil)
)

func (broker *embeddedRelayBroker) freezeRelayBrokerCheckpoint(ctx context.Context,
	request relaySQLiteCheckpointRequest) (relayFrozenBrokerCheckpoint, error) {
	lease, err := broker.freezeEmbeddedRelaySnapshot(ctx, request, false)
	if err != nil {
		return nil, err
	}
	return lease, nil
}

func (broker *embeddedRelayBroker) freezeFinalRelayBrokerCheckpoint(ctx context.Context,
	request relaySQLiteCheckpointRequest) (relayFinalFrozenBrokerCheckpoint, error) {
	lease, err := broker.freezeEmbeddedRelaySnapshot(ctx, request, true)
	if err != nil {
		return nil, err
	}
	return lease, nil
}

// The aggregate holds the authenticated host and SQLite effect fences before
// entering here. This lock drains the remaining broker operations. Stream
// admission already disables TTL, consumers and autonomous removal.
func (broker *embeddedRelayBroker) freezeEmbeddedRelaySnapshot(ctx context.Context,
	request relaySQLiteCheckpointRequest, final bool) (*embeddedRelaySnapshotLease, error) {
	scope := relaypolicy.FriendCodeScope{RelayID: request.Binding.RelayID, GenerationID: request.Binding.Generation}
	name, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil || !request.valid() || name != broker.streamID || broker.backupStore == "" {
		return nil, errRelayAggregateCheckpointInvalid
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !broker.mu.TryLock() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
	lease := &embeddedRelaySnapshotLease{broker: broker, scope: scope, request: request, active: true, final: final}
	if err := lease.requireCurrent(ctx); err != nil {
		broker.mu.Unlock()
		return nil, err
	}
	return lease, nil
}

func (lease *embeddedRelaySnapshotLease) requireCurrent(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !lease.active || lease.broker.server == nil || lease.broker.stream == nil ||
		lease.broker.connection == nil || !lease.broker.connection.IsConnected() {
		return errRelayAggregateCheckpointInvalid
	}
	return nil
}

func (lease *embeddedRelaySnapshotLease) close() error {
	err := lease.requireCurrent(context.Background())
	if err != nil {
		if lease.active && !lease.final {
			_ = lease.retire()
		}
		return err
	}
	lease.active = false
	lease.broker.mu.Unlock()
	return nil
}

func (lease *embeddedRelaySnapshotLease) retire() error {
	if !lease.active {
		return errRelayAggregateCheckpointInvalid
	}
	lease.broker.closeLocked()
	lease.active = false
	lease.broker.mu.Unlock()
	return nil
}

func relayJetStreamAPIRequest[T any](ctx context.Context, conn *nats.Conn, subject string, request any, response *T) error {
	var body []byte
	if request != nil {
		var err error
		body, err = json.Marshal(request)
		if err != nil {
			return err
		}
	}
	result, err := conn.RequestWithContext(ctx, subject, body)
	if err != nil {
		return err
	}
	return json.Unmarshal(result.Data, response)
}

func relayJetStreamSnapshotStateMatches(actual jetstream.StreamState, expected natsserver.StreamState) bool {
	firstSequenceMatches := actual.FirstSeq == expected.FirstSeq
	// A rebuilt, never-used stream starts at sequence 1 in JetStream v2.15.
	// Its live pre-capture state can still report the uninitialized sequence 0.
	if expected.Msgs == 0 && expected.LastSeq == 0 && expected.FirstSeq == 0 &&
		actual.Msgs == 0 && actual.LastSeq == 0 && actual.FirstSeq == 1 {
		firstSequenceMatches = true
	}
	return actual.Msgs == expected.Msgs && actual.Bytes == expected.Bytes && firstSequenceMatches &&
		actual.LastSeq == expected.LastSeq && actual.FirstTime.Equal(expected.FirstTime) &&
		actual.LastTime.Equal(expected.LastTime) && actual.Consumers == 0 && expected.Consumers == 0 &&
		actual.Lost == nil && expected.Lost == nil
}

func (lease *embeddedRelaySnapshotLease) writeSnapshot(ctx context.Context, out io.Writer) error {
	if lease.broker.streamV2 != nil {
		return lease.writeSnapshotV2(ctx, out)
	}
	if err := lease.requireCurrent(ctx); err != nil {
		return err
	}
	if lease.payloadOffset != 0 {
		return errRelayAggregateCheckpointInvalid
	}
	broker, conn := lease.broker, lease.broker.connection
	info, err := broker.stream.Info(ctx)
	if err != nil {
		return err
	}
	inbox := nats.NewInbox()
	chunks, err := conn.SubscribeSync(inbox)
	if err != nil {
		return err
	}
	defer chunks.Unsubscribe()
	if err := chunks.SetPendingLimits(32, 2*embeddedRelaySnapshotWindow); err != nil {
		return err
	}
	if err := conn.FlushWithContext(ctx); err != nil {
		return err
	}
	var response natsserver.JSApiStreamSnapshotResponse
	err = relayJetStreamAPIRequest(ctx, conn, fmt.Sprintf(natsserver.JSApiStreamSnapshotT, broker.streamID),
		natsserver.JSApiStreamSnapshotRequest{DeliverSubject: inbox, CheckMsgs: true, NoConsumers: true,
			ChunkSize: embeddedRelaySnapshotChunk, WindowSize: embeddedRelaySnapshotWindow}, &response)
	if err != nil || response.Error != nil || response.Type != natsserver.JSApiStreamSnapshotResponseType ||
		response.Config == nil || response.Config.Name != broker.streamID || response.State == nil ||
		!relayJetStreamSnapshotStateMatches(info.State, *response.State) {
		return fmt.Errorf("negotiate embedded snapshot: %w", errors.Join(errRelayAggregateCheckpointInvalid, err))
	}
	descriptor := embeddedRelaySnapshotDescriptor{Request: lease.request,
		Stream: natsserver.JSApiStreamRestoreRequest{Config: *response.Config, State: *response.State}}
	header, err := json.Marshal(descriptor)
	if err != nil || len(header) > embeddedRelaySnapshotDescriptorLimit {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	digest := sha256.New()
	writer := io.MultiWriter(out, digest)
	prefix := binary.BigEndian.AppendUint32([]byte(embeddedRelaySnapshotMagic), uint32(len(header)))
	if _, err := writer.Write(prefix); err != nil {
		return err
	}
	if _, err := writer.Write(header); err != nil {
		return err
	}
	offset := int64(len(prefix) + len(header))
	size := offset
	for {
		part, err := chunks.NextMsgWithContext(ctx)
		if err != nil {
			return err
		}
		status := part.Header.Get("Status")
		if len(part.Data) == 0 {
			if part.Reply != "" || (status != "204" && status != "") || size == offset {
				return errRelayAggregateCheckpointInvalid
			}
			break
		}
		if status != "" || len(part.Data) > embeddedRelaySnapshotChunk {
			return errRelayAggregateCheckpointInvalid
		}
		if _, err := writer.Write(part.Data); err != nil {
			return err
		}
		size += int64(len(part.Data))
		if part.Reply != "" {
			if err := part.Respond(nil); err != nil {
				return err
			}
		}
	}
	lease.sourceConfig, lease.descriptor = info.Config, descriptor
	lease.payloadOffset, lease.snapshotSize, lease.snapshotDigest = offset, size, digest.Sum(nil)
	return lease.requireCurrent(ctx)
}

func (lease *embeddedRelaySnapshotLease) verifySnapshot(ctx context.Context, ledger *sql.Tx, reader io.Reader) (result error) {
	if lease.broker.streamV2 != nil {
		return lease.verifySnapshotV2(ctx, ledger, reader)
	}
	if err := lease.requireCurrent(ctx); err != nil {
		return err
	}
	file, ok := reader.(io.ReadSeeker)
	if !ok || lease.payloadOffset == 0 || lease.snapshotSize <= lease.payloadOffset {
		return errRelayAggregateCheckpointInvalid
	}
	digest := sha256.New()
	if _, err := io.CopyN(digest, file, lease.snapshotSize); err != nil {
		return err
	}
	if _, err := io.ReadFull(file, make([]byte, 1)); err != io.EOF || !bytes.Equal(digest.Sum(nil), lease.snapshotDigest) {
		return errRelayAggregateCheckpointInvalid
	}
	if _, err := file.Seek(lease.payloadOffset, io.SeekStart); err != nil {
		return err
	}
	// Only bytes generated by this frozen writer are admitted to JetStream's
	// restore parser. The verifier owns a fresh private broker on the held volume.
	directory, err := os.MkdirTemp(lease.broker.backupStore, ".checkpoint-verify-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(directory)) }()
	broker, err := startEmbeddedRelayBroker(ctx, directory, lease.broker.backupMaxStoreBytes)
	if err != nil {
		return err
	}
	defer broker.Close()
	broker.streamID, broker.maxBytes = lease.broker.streamID, lease.broker.maxBytes
	snapshot := io.LimitReader(file, lease.snapshotSize-lease.payloadOffset)
	if err := restoreEmbeddedRelaySnapshot(ctx, broker.connection, broker.streamID, lease.descriptor.Stream, snapshot); err != nil {
		return fmt.Errorf("restore embedded snapshot for verification: %w", err)
	}
	if err := broker.openStream(ctx, lease.sourceConfig, false); err != nil {
		return fmt.Errorf("open restored embedded stream: %w", err)
	}
	info, err := broker.stream.Info(ctx)
	if err != nil || !relayJetStreamSnapshotStateMatches(info.State, lease.descriptor.Stream.State) {
		return fmt.Errorf("compare restored embedded stream state: %w", errors.Join(errRelayAggregateCheckpointInvalid, err))
	}
	lookup := func(ctx context.Context, key string) (*relaypolicy.BrokerFriendRequest, bool, error) {
		raw, err := broker.lookup(ctx, key)
		if err != nil || raw == nil {
			return nil, false, err
		}
		metadata, terminal, err := broker.metadata(raw)
		if err != nil {
			return nil, false, err
		}
		if terminal && metadata.Sequence != 0 {
			if _, err := broker.stream.GetMsg(ctx, metadata.Sequence); !errors.Is(err, jetstream.ErrMsgNotFound) {
				return nil, false, errors.Join(errRelayAggregateCheckpointInvalid, err)
			}
		}
		return &metadata, terminal, nil
	}
	count, err := relaypolicy.VerifyDeviceMailboxBrokerCheckpoint(ctx, ledger, lease.scope, lease.broker.backupBudget,
		lease.broker.backupDeviceMaxBytes, lookup)
	if err != nil || count > info.State.Msgs {
		return fmt.Errorf("reconcile restored embedded stream with SQLite: %w", errors.Join(errRelayAggregateCheckpointInvalid, err))
	}
	if policy := lease.broker.backupFirstContact; policy != nil {
		firstContactCount, err := relaypolicy.VerifyFirstContactBrokerCheckpoint(ctx, ledger, lease.scope, *policy, lookup)
		if err != nil || firstContactCount > info.State.Msgs-count {
			return fmt.Errorf("reconcile restored first-contact stream with SQLite: %w", errors.Join(errRelayAggregateCheckpointInvalid, err))
		}
		count += firstContactCount
	}
	if opaque, err := qualifiedOpaqueSnapshotPolicy(ctx, ledger, lease.broker.backupOpaqueFriend); err != nil {
		return err
	} else if opaque {
		policy := lease.broker.backupOpaqueFriend
		opaqueCount, err := relaypolicy.VerifyOpaqueFriendBrokerCheckpoint(ctx, ledger, lease.scope, *policy, lookup)
		if err != nil || opaqueCount > info.State.Msgs-count {
			return fmt.Errorf("reconcile restored pre-accept stream with SQLite: %w",
				errors.Join(errRelayAggregateCheckpointInvalid, err))
		}
		count += opaqueCount
	}
	if count != info.State.Msgs {
		return errRelayAggregateCheckpointInvalid
	}
	return lease.requireCurrent(ctx)
}

func qualifiedOpaqueSnapshotPolicy(ctx context.Context, ledger *sql.Tx,
	policy *relaypolicy.OpaqueFriendLimits) (bool, error) {
	if ledger == nil {
		return false, errRelayAggregateCheckpointInvalid
	}
	var schema int
	var hasSchema bool
	if err := ledger.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
		WHERE type='table' AND name='relay_policy_schema')`).Scan(&hasSchema); err != nil {
		return false, errRelayAggregateCheckpointInvalid
	}
	if hasSchema {
		if err := ledger.QueryRowContext(ctx, `SELECT version FROM main.relay_policy_schema WHERE id=1`).Scan(&schema); err != nil {
			return false, errRelayAggregateCheckpointInvalid
		}
	}
	if schema == 0 || schema == 1 {
		return false, nil
	}
	if schema != 2 || policy == nil {
		// A matching authority head does not establish freshness or even
		// consistency of mutable event/broker payload state.
		return false, errRelayAggregateCheckpointInvalid
	}
	return true, nil
}

func restoreEmbeddedRelaySnapshot(ctx context.Context, conn *nats.Conn, stream string,
	descriptor natsserver.JSApiStreamRestoreRequest, snapshot io.Reader) error {
	var response natsserver.JSApiStreamRestoreResponse
	err := relayJetStreamAPIRequest(ctx, conn, fmt.Sprintf(natsserver.JSApiStreamRestoreT, stream), descriptor, &response)
	if err != nil || response.Error != nil || response.Type != natsserver.JSApiStreamRestoreResponseType || response.DeliverSubject == "" {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	chunk := make([]byte, embeddedRelaySnapshotChunk)
	for {
		size, err := io.ReadFull(snapshot, chunk)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if size == 0 {
			break
		}
		ack, err := conn.RequestWithContext(ctx, response.DeliverSubject, chunk[:size])
		if err != nil || len(ack.Data) != 0 || ack.Header.Get("Status") != "" {
			return errors.Join(errRelayAggregateCheckpointInvalid, err)
		}
	}
	var completion natsserver.ApiResponse
	err = relayJetStreamAPIRequest(ctx, conn, response.DeliverSubject, nil, &completion)
	if err != nil || completion.Error != nil || completion.Type != natsserver.JSApiStreamCreateResponseType {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	return nil
}
