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

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

type embeddedRelaySnapshotDescriptorV2 struct {
	Request  relaySQLiteCheckpointRequest
	Legacy   natsserver.JSApiStreamRestoreRequest
	DeviceV2 natsserver.JSApiStreamRestoreRequest
}

type negotiatedRelaySnapshot struct {
	streamID   string
	info       *jetstream.StreamInfo
	descriptor natsserver.JSApiStreamRestoreRequest
	chunks     *nats.Subscription
}

func negotiateRelaySnapshot(ctx context.Context, broker *embeddedRelayBroker,
	stream jetstream.Stream, streamID string) (*negotiatedRelaySnapshot, error) {
	info, err := stream.Info(ctx)
	if err != nil {
		return nil, err
	}
	inbox := nats.NewInbox()
	chunks, err := broker.connection.SubscribeSync(inbox)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = chunks.Unsubscribe()
		}
	}()
	if err := chunks.SetPendingLimits(32, 2*embeddedRelaySnapshotWindow); err != nil {
		return nil, err
	}
	if err := broker.connection.FlushWithContext(ctx); err != nil {
		return nil, err
	}
	var response natsserver.JSApiStreamSnapshotResponse
	err = relayJetStreamAPIRequest(ctx, broker.connection, fmt.Sprintf(natsserver.JSApiStreamSnapshotT, streamID),
		natsserver.JSApiStreamSnapshotRequest{DeliverSubject: inbox, CheckMsgs: true, NoConsumers: true,
			ChunkSize: embeddedRelaySnapshotChunk, WindowSize: embeddedRelaySnapshotWindow}, &response)
	if err != nil || response.Error != nil || response.Type != natsserver.JSApiStreamSnapshotResponseType ||
		response.Config == nil || response.Config.Name != streamID || response.State == nil ||
		!relayJetStreamSnapshotStateMatches(info.State, *response.State) {
		return nil, fmt.Errorf("negotiate v2 embedded snapshot: %w", errors.Join(errRelayAggregateCheckpointInvalid, err))
	}
	ready = true
	return &negotiatedRelaySnapshot{streamID: streamID, info: info,
		descriptor: natsserver.JSApiStreamRestoreRequest{Config: *response.Config, State: *response.State}, chunks: chunks}, nil
}

func writeFramedRelaySnapshot(ctx context.Context, writer io.Writer, snapshot *negotiatedRelaySnapshot) (int64, error) {
	var size int64
	for {
		part, err := snapshot.chunks.NextMsgWithContext(ctx)
		if err != nil {
			return size, err
		}
		status := part.Header.Get("Status")
		if len(part.Data) == 0 {
			if part.Reply != "" || status != "204" && status != "" || size == 0 {
				return size, errRelayAggregateCheckpointInvalid
			}
			var end [4]byte
			_, err := writer.Write(end[:])
			return size + 4, err
		}
		if status != "" || len(part.Data) > embeddedRelaySnapshotChunk {
			return size, errRelayAggregateCheckpointInvalid
		}
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(part.Data)))
		if _, err := writer.Write(length[:]); err != nil {
			return size, err
		}
		if _, err := writer.Write(part.Data); err != nil {
			return size, err
		}
		size += int64(len(part.Data) + 4)
		if part.Reply != "" {
			if err := part.Respond(nil); err != nil {
				return size, err
			}
		}
	}
}

func (lease *embeddedRelaySnapshotLease) writeSnapshotV2(ctx context.Context, out io.Writer) error {
	if err := lease.requireCurrent(ctx); err != nil {
		return err
	}
	if lease.payloadOffset != 0 || lease.broker.streamV2 == nil || lease.broker.streamV2ID == "" {
		return errRelayAggregateCheckpointInvalid
	}
	legacy, err := negotiateRelaySnapshot(ctx, lease.broker, lease.broker.stream, lease.broker.streamID)
	if err != nil {
		return err
	}
	defer legacy.chunks.Unsubscribe()
	v2, err := negotiateRelaySnapshot(ctx, lease.broker, lease.broker.streamV2, lease.broker.streamV2ID)
	if err != nil {
		return err
	}
	defer v2.chunks.Unsubscribe()
	descriptor := embeddedRelaySnapshotDescriptorV2{Request: lease.request, Legacy: legacy.descriptor, DeviceV2: v2.descriptor}
	header, err := json.Marshal(descriptor)
	if err != nil || len(header) > embeddedRelaySnapshotDescriptorLimit {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	digest := sha256.New()
	writer := io.MultiWriter(out, digest)
	prefix := binary.BigEndian.AppendUint32([]byte(embeddedRelaySnapshotV2Magic), uint32(len(header)))
	if _, err := writer.Write(prefix); err != nil {
		return err
	}
	if _, err := writer.Write(header); err != nil {
		return err
	}
	offset := int64(len(prefix) + len(header))
	first, err := writeFramedRelaySnapshot(ctx, writer, legacy)
	if err != nil {
		return err
	}
	second, err := writeFramedRelaySnapshot(ctx, writer, v2)
	if err != nil {
		return err
	}
	lease.sourceConfig, lease.sourceConfigV2 = legacy.info.Config, v2.info.Config
	lease.sourceDescriptorV2 = descriptor
	lease.payloadOffset, lease.snapshotSize, lease.snapshotDigest = offset, offset+first+second, digest.Sum(nil)
	return lease.requireCurrent(ctx)
}

type framedRelaySnapshotReader struct {
	source io.Reader
	left   uint32
	done   bool
}

func (reader *framedRelaySnapshotReader) Read(out []byte) (int, error) {
	if len(out) == 0 {
		return 0, nil
	}
	if reader.done {
		return 0, io.EOF
	}
	if reader.left == 0 {
		var header [4]byte
		if _, err := io.ReadFull(reader.source, header[:]); err != nil {
			return 0, errRelayAggregateCheckpointInvalid
		}
		reader.left = binary.BigEndian.Uint32(header[:])
		if reader.left == 0 {
			reader.done = true
			return 0, io.EOF
		}
		if reader.left > embeddedRelaySnapshotChunk {
			return 0, errRelayAggregateCheckpointInvalid
		}
	}
	want := min(len(out), int(reader.left))
	n, err := io.ReadFull(reader.source, out[:want])
	if err != nil {
		return n, errRelayAggregateCheckpointInvalid
	}
	reader.left -= uint32(n)
	return n, nil
}

func (lease *embeddedRelaySnapshotLease) verifySnapshotV2(ctx context.Context, ledger *sql.Tx,
	input io.Reader) (result error) {
	if err := lease.requireCurrent(ctx); err != nil {
		return err
	}
	file, ok := input.(io.ReadSeeker)
	if !ok || ledger == nil || lease.payloadOffset == 0 || lease.snapshotSize <= lease.payloadOffset ||
		lease.sourceConfigV2.Name != lease.broker.streamV2ID {
		return errRelayAggregateCheckpointInvalid
	}
	digest := sha256.New()
	if _, err := io.CopyN(digest, file, lease.snapshotSize); err != nil {
		return err
	}
	if _, err := io.ReadFull(file, make([]byte, 1)); err != io.EOF ||
		!bytes.Equal(digest.Sum(nil), lease.snapshotDigest) {
		return errRelayAggregateCheckpointInvalid
	}
	if _, err := file.Seek(lease.payloadOffset, io.SeekStart); err != nil {
		return err
	}
	var unsafe bool
	if err := ledger.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.relay_device_mailbox_v2_retire_intent
		WHERE relay_id = ? AND generation_id = ?) OR EXISTS (
		SELECT 1 FROM main.relay_device_mailbox_v2_retired AS r
		JOIN main.relay_device_mailbox_broker_slots AS s
		USING (relay_id, generation_id, sender_id, sender_device_id, envelope_id)
		WHERE r.relay_id = ? AND r.generation_id = ?)`,
		lease.scope.RelayID, lease.scope.GenerationID, lease.scope.RelayID, lease.scope.GenerationID).Scan(&unsafe); err != nil || unsafe {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	directory, err := os.MkdirTemp(lease.broker.backupStore, ".checkpoint-verify-v2-")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(directory)) }()
	broker, err := startEmbeddedRelayBroker(ctx, directory, lease.broker.backupMaxStoreBytes)
	if err != nil {
		return err
	}
	defer broker.Close()
	broker.streamID, broker.streamV2ID, broker.maxBytes = lease.broker.streamID, lease.broker.streamV2ID, lease.broker.maxBytes
	remaining := &io.LimitedReader{R: file, N: lease.snapshotSize - lease.payloadOffset}
	first := &framedRelaySnapshotReader{source: remaining}
	if err := restoreEmbeddedRelaySnapshot(ctx, broker.connection, broker.streamID,
		lease.sourceDescriptorV2.Legacy, first); err != nil || !first.done {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	second := &framedRelaySnapshotReader{source: remaining}
	if err := restoreEmbeddedRelaySnapshot(ctx, broker.connection, broker.streamV2ID,
		lease.sourceDescriptorV2.DeviceV2, second); err != nil || !second.done || remaining.N != 0 {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	if err := broker.openStream(ctx, lease.sourceConfig, false); err != nil {
		return err
	}
	if err := broker.openV2Stream(ctx, lease.broker.backupBudgetV2,
		lease.broker.backupDeviceMaxBytes, lease.sourceConfigV2.Storage, false); err != nil {
		return err
	}
	legacyInfo, err := broker.stream.Info(ctx)
	if err != nil || !relayJetStreamSnapshotStateMatches(legacyInfo.State, lease.sourceDescriptorV2.Legacy.State) {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	v2Info, err := broker.streamV2.Info(ctx)
	if err != nil || !relayJetStreamSnapshotStateMatches(v2Info.State, lease.sourceDescriptorV2.DeviceV2.State) {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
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
			stream, _, _, err := broker.streamForKey(key)
			if err != nil {
				return nil, false, err
			}
			if _, err := stream.GetMsg(ctx, metadata.Sequence); !errors.Is(err, jetstream.ErrMsgNotFound) {
				return nil, false, errors.Join(errRelayAggregateCheckpointInvalid, err)
			}
		}
		return &metadata, terminal, nil
	}
	deviceCount, err := relaypolicy.VerifyDeviceMailboxBrokerCheckpoint(ctx, ledger, lease.scope,
		lease.broker.backupBudget, lease.broker.backupDeviceMaxBytes, lookup)
	if err != nil {
		return err
	}
	v2Count, err := relaypolicy.VerifyDeviceMailboxBrokerCheckpointV2(ctx, ledger, lease.scope,
		lease.broker.backupBudgetV2, lease.broker.backupDeviceMaxBytes, lookup)
	if err != nil {
		return errors.Join(errRelayAggregateCheckpointInvalid, err)
	}
	legacyCount := deviceCount
	if policy := lease.broker.backupFirstContact; policy != nil {
		count, err := relaypolicy.VerifyFirstContactBrokerCheckpoint(ctx, ledger, lease.scope, *policy, lookup)
		if err != nil {
			return err
		}
		legacyCount += count
	}
	if route := lease.broker.f8Opaque; route != nil {
		if v2Count != 0 || route.broker != lease.broker || lease.broker.backupOpaqueFriend != nil {
			return errRelayAggregateCheckpointInvalid
		}
		v2Count, err = route.verifyCheckpoint(ctx, ledger, lease.scope, lookup)
		if err != nil {
			return errors.Join(errRelayAggregateCheckpointInvalid, err)
		}
	} else if opaque, err := qualifiedOpaqueSnapshotPolicy(ctx, ledger, lease.broker.backupOpaqueFriend); err != nil {
		return err
	} else if opaque {
		count, err := relaypolicy.VerifyOpaqueFriendBrokerCheckpoint(ctx, ledger, lease.scope,
			*lease.broker.backupOpaqueFriend, lookup)
		if err != nil {
			return err
		}
		legacyCount += count
	}
	if legacyCount != legacyInfo.State.Msgs || v2Count != v2Info.State.Msgs {
		return errRelayAggregateCheckpointInvalid
	}
	return lease.requireCurrent(ctx)
}
