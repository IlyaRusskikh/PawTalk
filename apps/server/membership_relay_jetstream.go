package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

const (
	relayBrokerSubject = "pawtalk.dm.v1."
	relayBrokerExpiry  = "PawTalk-Expires-Ms"
	relayBrokerMarker  = "PawTalk-Terminal"
	relayBrokerSource  = "PawTalk-Terminal-Source"
	relayBrokerSize    = "PawTalk-Terminal-Size"
	relayBrokerDigest  = "PawTalk-Terminal-Digest"

	relayBrokerOperationTimeout = 5 * time.Second
	relayBrokerEnvelopeCeiling  = 256 << 10
	relayBrokerMinPayloadCharge = 512
	relayBrokerMinMarkerCharge  = 512
	relayBrokerMemoryCeiling    = 8 << 20
)

var errEmbeddedRelayBroker = errors.New("embedded Relay broker unavailable or misconfigured")

type embeddedRelayBroker struct {
	mu                   sync.RWMutex
	server               *natsserver.Server
	connection           *nats.Conn
	jetstream            jetstream.JetStream
	stream               jetstream.Stream
	streamID             string
	mailboxStorageClass  string // Set once after validating the actual stream.
	maxBytes             int64
	scratchDir           string
	backupStore          string
	backupBudget         relaypolicy.DeviceMailboxBrokerBudget
	backupDeviceMaxBytes int64
	backupMaxStoreBytes  int64
	backupFirstContact   *relaypolicy.FirstContactBrokerBudget
	backupOpaqueFriend   *relaypolicy.OpaqueFriendLimits // nil until v4 capacity and event recovery qualify
}

var (
	_ relayDeviceBroker                      = (*embeddedRelayBroker)(nil)
	_ relaypolicy.DeviceMailboxCleanupBroker = (*embeddedRelayBroker)(nil)
)

// Only the qualified launch owner may supply the private, exclusively held
// generation directory. allowCreate permits initial creation or recovery of
// an interrupted, still-empty creation before provisioning the SQLite budget.
// The owner must keep the generation lease until Close returns.
func openEmbeddedRelayBroker(ctx context.Context, generationStore string, scope relaypolicy.FriendCodeScope,
	budget relaypolicy.DeviceMailboxBrokerBudget, maxEnvelopeBytes int64, allowCreate bool) (*embeddedRelayBroker, error) {
	return openEmbeddedRelayBrokerForOwner(ctx, generationStore, scope, budget, maxEnvelopeBytes, nil, allowCreate)
}

func openEmbeddedRelayBrokerForOwner(ctx context.Context, generationStore string, scope relaypolicy.FriendCodeScope,
	budget relaypolicy.DeviceMailboxBrokerBudget, maxEnvelopeBytes int64, firstContact *relaypolicy.FirstContactBrokerBudget,
	allowCreate bool) (*embeddedRelayBroker, error) {
	return openEmbeddedRelayBrokerStream(ctx, generationStore, scope, budget, maxEnvelopeBytes, firstContact, jetstream.FileStorage, allowCreate)
}

// Each volatile broker owns a fresh generation and a private JetStream
// metadata directory. No previous generation or snapshot can be passed in.
func createEmbeddedVolatileRelayBroker(ctx context.Context, relayID string, budget relaypolicy.DeviceMailboxBrokerBudget,
	maxEnvelopeBytes int64, firstContact *relaypolicy.FirstContactBrokerBudget) (*embeddedRelayBroker, relaypolicy.FriendCodeScope, error) {
	var empty relaypolicy.FriendCodeScope
	if !validHexID(relayID, 64) || budget.StreamID != "" {
		return nil, empty, errEmbeddedRelayBroker
	}
	generation, err := randomHex(32)
	if err != nil {
		return nil, empty, err
	}
	scope := relaypolicy.FriendCodeScope{RelayID: relayID, GenerationID: generation}
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		return nil, empty, err
	}
	scratch, err := os.MkdirTemp("", "pawtalk-relay-volatile-")
	if err != nil {
		return nil, empty, err
	}
	broker, err := openEmbeddedRelayBrokerStream(ctx, scratch, scope, budget, maxEnvelopeBytes, firstContact, jetstream.MemoryStorage, true)
	if err != nil {
		_ = os.RemoveAll(scratch)
		return nil, empty, err
	}
	broker.scratchDir = scratch
	return broker, scope, nil
}

func openEmbeddedRelayBrokerStream(ctx context.Context, generationStore string, scope relaypolicy.FriendCodeScope,
	budget relaypolicy.DeviceMailboxBrokerBudget, maxEnvelopeBytes int64, firstContact *relaypolicy.FirstContactBrokerBudget,
	storage jetstream.StorageType, allowCreate bool) (*embeddedRelayBroker, error) {
	name, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil || !validHexID(scope.RelayID, 64) || !validHexID(scope.GenerationID, 64) || name != budget.StreamID ||
		!filepath.IsAbs(generationStore) || budget.MaxRecords <= 0 || budget.MaxBytes < relayBrokerMinMarkerCharge ||
		budget.PayloadOverheadBytes < relayBrokerMinPayloadCharge || budget.MarkerBytes < relayBrokerMinMarkerCharge ||
		budget.MarkerBytes > budget.MaxBytes || maxEnvelopeBytes <= 0 || maxEnvelopeBytes > relayBrokerEnvelopeCeiling ||
		maxEnvelopeBytes > budget.MaxBytes-budget.PayloadOverheadBytes {
		return nil, errEmbeddedRelayBroker
	}
	maxRecords, maxStoreBytes, maxPayloadBytes := budget.MaxRecords, budget.MaxBytes, maxEnvelopeBytes
	if firstContact != nil {
		policy := *firstContact
		records, bytes, err := policy.Capacity(budget.PayloadOverheadBytes, budget.MarkerBytes)
		if err != nil || policy.MaxEnvelopeBytes > relayBrokerEnvelopeCeiling || records > math.MaxInt64-maxRecords ||
			bytes > math.MaxInt64-maxStoreBytes {
			return nil, errors.Join(errEmbeddedRelayBroker, err)
		}
		maxRecords += records
		maxStoreBytes += bytes
		maxPayloadBytes = max(maxPayloadBytes, policy.MaxEnvelopeBytes)
		firstContact = &policy
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	directory, err := os.Stat(generationStore)
	if err != nil || !directory.IsDir() {
		return nil, errors.Join(errEmbeddedRelayBroker, err)
	}
	ctx, cancel := context.WithTimeout(ctx, relayBrokerOperationTimeout)
	defer cancel()
	memoryBytes := int64(relayBrokerMemoryCeiling)
	if storage == jetstream.MemoryStorage {
		if !allowCreate || maxStoreBytes > memoryBytes {
			return nil, errEmbeddedRelayBroker
		}
		memoryBytes = maxStoreBytes
	}
	broker, err := startEmbeddedRelayBrokerWithMemoryLimit(ctx, generationStore, maxStoreBytes, memoryBytes)
	if err != nil {
		return nil, err
	}
	broker.streamID, broker.maxBytes = name, maxPayloadBytes
	if storage == jetstream.FileStorage {
		broker.backupStore, broker.backupBudget = generationStore, budget
		broker.backupDeviceMaxBytes, broker.backupMaxStoreBytes, broker.backupFirstContact = maxEnvelopeBytes, maxStoreBytes, firstContact
	}
	config := jetstream.StreamConfig{
		Name: name, Subjects: []string{relayBrokerSubject + "*"}, Storage: storage, Retention: jetstream.LimitsPolicy,
		Discard: jetstream.DiscardNew, MaxMsgs: maxRecords, MaxBytes: maxStoreBytes, MaxMsgsPerSubject: 1,
		MaxMsgSize: int32(maxPayloadBytes + relayBrokerMinPayloadCharge), Replicas: 1, MaxConsumers: 1,
		DenyDelete: true, DenyPurge: true, PersistMode: jetstream.DefaultPersistMode,
	}
	if err := broker.openStream(ctx, config, allowCreate); err != nil {
		broker.Close()
		return nil, err
	}
	switch storage {
	case jetstream.MemoryStorage:
		broker.mailboxStorageClass = "volatile"
	case jetstream.FileStorage:
		broker.mailboxStorageClass = "persistent"
	}
	return broker, nil
}

func startEmbeddedRelayBroker(ctx context.Context, store string, maxStoreBytes int64) (*embeddedRelayBroker, error) {
	return startEmbeddedRelayBrokerWithMemoryLimit(ctx, store, maxStoreBytes, relayBrokerMemoryCeiling)
}

func startEmbeddedRelayBrokerWithMemoryLimit(ctx context.Context, store string, maxStoreBytes, maxMemoryBytes int64) (*embeddedRelayBroker, error) {
	ctx, cancel := context.WithTimeout(ctx, relayBrokerOperationTimeout)
	defer cancel()
	server, err := natsserver.NewServer(&natsserver.Options{
		DontListen: true, NoSigs: true, JetStream: true, SyncAlways: true,
		StoreDir: store, JetStreamMaxMemory: maxMemoryBytes, JetStreamMaxStore: maxStoreBytes,
	})
	if err != nil {
		return nil, errors.Join(errEmbeddedRelayBroker, err)
	}
	broker := &embeddedRelayBroker{server: server}
	started := false
	defer func() {
		if !started {
			broker.Close()
		}
	}()
	server.Start()
	deadline, _ := ctx.Deadline()
	if !server.ReadyForConnections(time.Until(deadline)) || !embeddedRelayBrokerLocal(server) {
		return nil, errEmbeddedRelayBroker
	}
	broker.connection, err = nats.Connect(nats.DefaultURL, nats.InProcessServer(server), nats.NoReconnect(), nats.Timeout(time.Until(deadline)))
	if err != nil {
		return nil, errors.Join(errEmbeddedRelayBroker, err)
	}
	broker.jetstream, err = jetstream.New(broker.connection)
	if err != nil {
		return nil, errors.Join(errEmbeddedRelayBroker, err)
	}
	started = true
	return broker, nil
}

func embeddedRelayBrokerLocal(server *natsserver.Server) bool {
	return server.Addr() == nil && server.MonitorAddr() == nil && server.ClusterAddr() == nil &&
		server.ProfilerAddr() == nil
}

func (broker *embeddedRelayBroker) openStream(ctx context.Context, config jetstream.StreamConfig, allowCreate bool) error {
	listed := broker.jetstream.StreamNames(ctx)
	found := false
	for name := range listed.Name() {
		if found || name != config.Name {
			return errEmbeddedRelayBroker
		}
		found = true
	}
	if err := listed.Err(); err != nil {
		return errors.Join(errEmbeddedRelayBroker, err)
	}
	var err error
	if found {
		broker.stream, err = broker.jetstream.Stream(ctx, config.Name)
	} else if allowCreate {
		broker.stream, err = broker.jetstream.CreateStream(ctx, config)
	} else {
		return errEmbeddedRelayBroker
	}
	if err != nil {
		return errors.Join(errEmbeddedRelayBroker, err)
	}
	info, err := broker.stream.Info(ctx)
	if err != nil {
		return errors.Join(errEmbeddedRelayBroker, err)
	}
	actual := info.Config
	if actual.Name != config.Name || !slices.Equal(actual.Subjects, config.Subjects) || actual.Storage != config.Storage ||
		actual.Retention != config.Retention || actual.Discard != config.Discard || actual.DiscardNewPerSubject ||
		actual.MaxMsgs != config.MaxMsgs || actual.MaxBytes != config.MaxBytes || actual.MaxMsgsPerSubject != config.MaxMsgsPerSubject ||
		actual.MaxMsgSize != config.MaxMsgSize || actual.Replicas != config.Replicas || actual.MaxConsumers != config.MaxConsumers ||
		actual.PersistMode != config.PersistMode || actual.MaxAge != 0 || actual.NoAck || actual.SubjectDeleteMarkerTTL != 0 ||
		!actual.DenyDelete || !actual.DenyPurge || actual.AllowRollup || actual.AllowMsgTTL || actual.Sealed ||
		actual.AllowDirect || actual.AllowMsgCounter || actual.AllowMsgSchedules || actual.AllowAtomicPublish || actual.AllowBatchPublish ||
		actual.Mirror != nil || len(actual.Sources) != 0 || actual.SubjectTransform != nil || actual.RePublish != nil ||
		info.State.Consumers != 0 || (allowCreate && (info.State.Msgs != 0 || info.State.LastSeq != 0)) {
		return errEmbeddedRelayBroker
	}
	return nil
}

func (broker *embeddedRelayBroker) Close() {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	broker.closeLocked()
}

func (broker *embeddedRelayBroker) closeLocked() {
	if broker.connection != nil {
		broker.connection.Close()
		broker.connection = nil
	}
	if broker.server != nil {
		broker.server.Shutdown()
		broker.server.WaitForShutdown()
		broker.server = nil
	}
	broker.jetstream, broker.stream = nil, nil
	if broker.scratchDir != "" {
		_ = os.RemoveAll(broker.scratchDir)
		broker.scratchDir = ""
	}
}

func (broker *embeddedRelayBroker) lookup(ctx context.Context, key string) (*jetstream.RawStreamMsg, error) {
	if broker.stream == nil {
		return nil, errEmbeddedRelayBroker
	}
	if !validHexID(key, 64) {
		return nil, relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	subject := relayBrokerSubject + key
	raw, err := broker.stream.GetLastMsgForSubject(ctx, subject)
	return checkedRelayBrokerMessage(raw, err, subject)
}

func checkedRelayBrokerMessage(raw *jetstream.RawStreamMsg, err error, subject string) (*jetstream.RawStreamMsg, error) {
	if errors.Is(err, jetstream.ErrMsgNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if raw == nil || raw.Subject != subject || raw.Sequence == 0 || raw.Sequence > math.MaxInt64 {
		return nil, relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	return raw, nil
}

// Expiry is authenticated by the SQLite reservation and kept as metadata in
// JetStream. Automatic expiry would remove the terminal re-publication fence.
func (broker *embeddedRelayBroker) metadata(raw *jetstream.RawStreamMsg) (relaypolicy.BrokerFriendRequest, bool, error) {
	conflict := relaypolicy.ErrDeviceEnvelopeBrokerConflict
	expires, err := brokerHeaderInt64(raw.Header, relayBrokerExpiry)
	if err != nil || expires <= 0 {
		return relaypolicy.BrokerFriendRequest{}, false, conflict
	}
	info := relaypolicy.BrokerFriendRequest{Sequence: raw.Sequence, ExpiresAt: time.UnixMilli(expires)}
	marker := raw.Header.Values(relayBrokerMarker)
	switch {
	case len(marker) == 0:
		if len(raw.Data) == 0 || int64(len(raw.Data)) > broker.maxBytes || len(raw.Header.Values(relayBrokerSource)) != 0 ||
			len(raw.Header.Values(relayBrokerSize)) != 0 || len(raw.Header.Values(relayBrokerDigest)) != 0 {
			return info, false, conflict
		}
		info.CiphertextBytes, info.CiphertextDigest = int64(len(raw.Data)), sha256.Sum256(raw.Data)
		return info, false, nil
	case len(marker) == 1 && marker[0] == "1":
		source, sourceErr := brokerHeaderInt64(raw.Header, relayBrokerSource)
		size, sizeErr := brokerHeaderInt64(raw.Header, relayBrokerSize)
		digest := raw.Header.Get(relayBrokerDigest)
		if len(raw.Data) != 0 || len(raw.Header.Values(relayBrokerDigest)) != 1 || sourceErr != nil || source < 0 || uint64(source) >= raw.Sequence ||
			sizeErr != nil || size <= 0 || size > broker.maxBytes || !validHexID(digest, 64) {
			return info, false, conflict
		}
		if _, err := hex.Decode(info.CiphertextDigest[:], []byte(digest)); err != nil {
			return info, false, conflict
		}
		info.Sequence, info.CiphertextBytes = uint64(source), size
		return info, true, nil
	default:
		return info, false, conflict
	}
}

func brokerHeaderInt64(header nats.Header, key string) (int64, error) {
	values := header.Values(key)
	if len(values) != 1 {
		return 0, relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	value := values[0]
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || strconv.FormatInt(parsed, 10) != value {
		return 0, relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	return parsed, nil
}

func (broker *embeddedRelayBroker) Lookup(ctx context.Context, key string) (*relaypolicy.BrokerFriendRequest, error) {
	ctx, cancel := context.WithTimeout(ctx, relayBrokerOperationTimeout)
	defer cancel()
	broker.mu.RLock()
	defer broker.mu.RUnlock()
	raw, err := broker.lookup(ctx, key)
	if err != nil || raw == nil {
		return nil, err
	}
	info, terminal, err := broker.metadata(raw)
	if err != nil || terminal {
		return nil, err
	}
	return &info, nil
}

func (broker *embeddedRelayBroker) Get(ctx context.Context, key string, sequence uint64,
	maxBytes int64) (*relaypolicy.FriendRequestBrokerDelivery, error) {
	ctx, cancel := context.WithTimeout(ctx, relayBrokerOperationTimeout)
	defer cancel()
	broker.mu.RLock()
	defer broker.mu.RUnlock()
	if broker.stream == nil {
		return nil, errEmbeddedRelayBroker
	}
	if !validHexID(key, 64) || sequence == 0 || sequence > math.MaxInt64 || maxBytes <= 0 {
		return nil, relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	raw, err := broker.stream.GetMsg(ctx, sequence)
	raw, err = checkedRelayBrokerMessage(raw, err, relayBrokerSubject+key)
	if err != nil || raw == nil {
		return nil, err
	}
	info, terminal, err := broker.metadata(raw)
	if err != nil || terminal {
		return nil, err
	}
	if info.Sequence != sequence || info.CiphertextBytes > maxBytes {
		return nil, relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	return &relaypolicy.FriendRequestBrokerDelivery{Sequence: sequence, Ciphertext: raw.Data, ExpiresAt: info.ExpiresAt}, nil
}

func (broker *embeddedRelayBroker) put(ctx context.Context, msg *nats.Msg, predecessor uint64) error {
	ack, err := broker.jetstream.PublishMsg(ctx, msg, jetstream.WithExpectStream(broker.streamID), jetstream.WithExpectLastSequencePerSubject(predecessor))
	if err != nil {
		return err
	}
	if ack == nil || ack.Stream != broker.streamID || ack.Duplicate || ack.Sequence <= predecessor || ack.Sequence > math.MaxInt64 {
		return relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	return nil
}

func validRelayBrokerExpiry(expires time.Time) bool {
	return expires.UnixMilli() > 0 && expires.Equal(time.UnixMilli(expires.UnixMilli()))
}

func (broker *embeddedRelayBroker) PutIfAbsent(ctx context.Context, key string, ciphertext []byte, expires time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, relayBrokerOperationTimeout)
	defer cancel()
	broker.mu.RLock()
	defer broker.mu.RUnlock()
	if broker.stream == nil {
		return errEmbeddedRelayBroker
	}
	if !validHexID(key, 64) || len(ciphertext) == 0 || int64(len(ciphertext)) > broker.maxBytes || !validRelayBrokerExpiry(expires) {
		return relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	msg := nats.NewMsg(relayBrokerSubject + key)
	msg.Data = ciphertext
	msg.Header.Set(relayBrokerExpiry, strconv.FormatInt(expires.UnixMilli(), 10))
	return broker.put(ctx, msg, 0)
}

func (broker *embeddedRelayBroker) mark(ctx context.Context, key string, expected relaypolicy.BrokerFriendRequest) error {
	msg := nats.NewMsg(relayBrokerSubject + key)
	msg.Header.Set(relayBrokerMarker, "1")
	msg.Header.Set(relayBrokerSource, strconv.FormatUint(expected.Sequence, 10))
	msg.Header.Set(relayBrokerExpiry, strconv.FormatInt(expected.ExpiresAt.UnixMilli(), 10))
	msg.Header.Set(relayBrokerSize, strconv.FormatInt(expected.CiphertextBytes, 10))
	msg.Header.Set(relayBrokerDigest, hex.EncodeToString(expected.CiphertextDigest[:]))
	return broker.put(ctx, msg, expected.Sequence)
}

func (broker *embeddedRelayBroker) Delete(ctx context.Context, key string, sequence uint64) error {
	ctx, cancel := context.WithTimeout(ctx, relayBrokerOperationTimeout)
	defer cancel()
	broker.mu.RLock()
	defer broker.mu.RUnlock()
	raw, err := broker.lookup(ctx, key)
	if err != nil {
		return err
	}
	if sequence == 0 || raw == nil {
		return relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	info, terminal, err := broker.metadata(raw)
	if err != nil || info.Sequence != sequence {
		return errors.Join(relaypolicy.ErrDeviceEnvelopeBrokerConflict, err)
	}
	if terminal {
		return nil
	}
	return broker.mark(ctx, key, info)
}

func (broker *embeddedRelayBroker) ConfirmAbsent(ctx context.Context, key string, expected relaypolicy.BrokerFriendRequest) error {
	ctx, cancel := context.WithTimeout(ctx, relayBrokerOperationTimeout)
	defer cancel()
	broker.mu.RLock()
	defer broker.mu.RUnlock()
	if expected.Sequence > math.MaxInt64 || expected.CiphertextBytes <= 0 || expected.CiphertextBytes > broker.maxBytes ||
		!validRelayBrokerExpiry(expected.ExpiresAt) {
		return relaypolicy.ErrDeviceEnvelopeBrokerConflict
	}
	raw, err := broker.lookup(ctx, key)
	if err != nil {
		return err
	}
	if raw == nil {
		if expected.Sequence != 0 {
			return relaypolicy.ErrDeviceEnvelopeBrokerConflict
		}
		markErr := broker.mark(ctx, key, expected)
		raw, err = broker.lookup(ctx, key)
		if err != nil || raw == nil {
			return errors.Join(relaypolicy.ErrDeviceEnvelopeBrokerPending, markErr, err)
		}
	}
	info, terminal, err := broker.metadata(raw)
	if err != nil || !terminal || (expected.Sequence != 0 && info.Sequence != expected.Sequence) ||
		info.CiphertextBytes != expected.CiphertextBytes || info.CiphertextDigest != expected.CiphertextDigest ||
		!info.ExpiresAt.Equal(expected.ExpiresAt) {
		return errors.Join(relaypolicy.ErrDeviceEnvelopeBrokerConflict, err)
	}
	if info.Sequence != 0 {
		if _, err := broker.stream.GetMsg(ctx, info.Sequence); !errors.Is(err, jetstream.ErrMsgNotFound) {
			return errors.Join(relaypolicy.ErrDeviceEnvelopeBrokerConflict, err)
		}
	}
	return ctx.Err()
}
