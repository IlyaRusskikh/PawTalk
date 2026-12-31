package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

func testEmbeddedRelayBrokerConfig(t *testing.T, generation string) (relaypolicy.FriendCodeScope, relaypolicy.DeviceMailboxBrokerBudget) {
	t.Helper()
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat(generation, 64)}
	streamID, err := relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	return scope, relaypolicy.DeviceMailboxBrokerBudget{StreamID: streamID, MaxRecords: 2, MaxBytes: 128 << 10,
		PayloadOverheadBytes: relayBrokerMinPayloadCharge, MarkerBytes: relayBrokerMinMarkerCharge}
}

func relayJetStreamTestKey(label string) string {
	digest := sha256.Sum256([]byte(label))
	return hex.EncodeToString(digest[:])
}

func TestEmbeddedRelayBrokerV2SeparateRetirableStreamRequiresExplicitCapacity(t *testing.T) {
	ctx := t.Context()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "e")
	create := func(total int64, legacyBudget relaypolicy.DeviceMailboxBrokerBudget) *embeddedRelayBroker {
		t.Helper()
		broker, err := startEmbeddedRelayBroker(ctx, t.TempDir(), total)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(broker.Close)
		broker.streamID, broker.maxBytes = budget.StreamID, 4096
		broker.streamV2ID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
		if err != nil {
			t.Fatal(err)
		}
		legacy := jetstream.StreamConfig{
			Name: budget.StreamID, Subjects: []string{relayBrokerSubject + "*"}, Storage: jetstream.FileStorage,
			Retention: jetstream.LimitsPolicy, Discard: jetstream.DiscardNew,
			MaxMsgs: legacyBudget.MaxRecords, MaxBytes: legacyBudget.MaxBytes, MaxMsgsPerSubject: 1,
			MaxMsgSize: int32(4096 + relayBrokerMinPayloadCharge), Replicas: 1, MaxConsumers: 1,
			DenyDelete: true, DenyPurge: true, PersistMode: jetstream.DefaultPersistMode,
		}
		if err := broker.openStream(ctx, legacy, true); err != nil {
			t.Fatal(err)
		}
		return broker
	}
	insufficient := create(budget.MaxBytes, budget)
	if err := insufficient.openV2Stream(ctx, budget, 4096, jetstream.FileStorage, true); err == nil {
		t.Fatal("created a second full-capacity stream without additional Host storage")
	}
	broker := create(2*budget.MaxBytes, budget)
	if err := broker.openV2Stream(ctx, budget, 4096, jetstream.FileStorage, true); err != nil {
		t.Fatal(err)
	}
	key := "v2-" + relayJetStreamTestKey("same opaque event namespace")
	data := []byte("synthetic encrypted mailbox packet")
	expires := time.Now().Add(time.Minute).Truncate(time.Millisecond)
	if err := broker.PutIfAbsent(ctx, key, data, expires); err != nil {
		t.Fatal(err)
	}
	got, err := broker.Lookup(ctx, key)
	if err != nil || got == nil || got.CiphertextBytes != int64(len(data)) {
		t.Fatalf("v2 lookup = %+v, %v", got, err)
	}
	if err := broker.retireTerminalV2(ctx, key, *got); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeBrokerConflict) {
		t.Fatalf("retired a deliverable ciphertext without terminal marker: %v", err)
	}
	if err := broker.Delete(ctx, key, got.Sequence); err != nil {
		t.Fatal(err)
	}
	if err := broker.ConfirmAbsent(ctx, key, *got); err != nil {
		t.Fatal(err)
	}
	wrong := *got
	wrong.CiphertextDigest[0] ^= 0xff
	if err := broker.retireTerminalV2(ctx, key, wrong); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeBrokerConflict) {
		t.Fatalf("retired a terminal marker with different ciphertext digest: %v", err)
	}
	if info, err := broker.streamV2.Info(ctx); err != nil || info.State.Msgs != 1 {
		t.Fatalf("expected one v2 terminal marker: %+v, %v", info, err)
	}
	if err := broker.retireTerminalV2(ctx, key, *got); err != nil {
		t.Fatalf("v2 stream refused qualified terminal retirement: %v", err)
	}
	if current, err := broker.Lookup(ctx, key); err != nil || current != nil {
		t.Fatalf("physically retired v2 broker record remains: %+v, %v", current, err)
	}
	if err := broker.retireTerminalV2(ctx, key, *got); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeBrokerMissing) {
		t.Fatalf("missing marker falsely proved replay-safe retirement: %v", err)
	}
	if info, err := broker.stream.Info(ctx); err != nil || info.State.Msgs != 0 {
		t.Fatalf("v2 packet entered legacy stream: %+v, %v", info, err)
	}
	split := budget
	split.MaxBytes /= 2
	partitioned := create(budget.MaxBytes, split)
	if err := partitioned.openV2Stream(ctx, split, 4096, jetstream.FileStorage, true); err != nil {
		t.Fatalf("equal partition exceeded the original Host total: %v", err)
	}
}

func TestEmbeddedRelayBrokerV2KeepsExactLegacyStreamAndBacklog(t *testing.T) {
	ctx := t.Context()
	scope, legacy := testEmbeddedRelayBrokerConfig(t, "f")
	directory := t.TempDir()
	broker, err := openEmbeddedRelayBrokerForOwner(ctx, directory, scope, legacy, 4096, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	key := relayJetStreamTestKey("backlog before F7")
	data := []byte("durable old generation ciphertext")
	expires := time.Now().Add(time.Hour).Truncate(time.Millisecond)
	if err := broker.PutIfAbsent(ctx, key, data, expires); err != nil {
		t.Fatal(err)
	}
	before, err := broker.Lookup(ctx, key)
	if err != nil || before == nil {
		t.Fatalf("old backlog: %+v, %v", before, err)
	}
	broker.Close()
	v2 := legacy
	v2.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2.MaxRecords, v2.MaxBytes = 4, 64<<10
	shrunk := legacy
	shrunk.MaxBytes--
	if rejected, err := openEmbeddedRelayBrokerForOwnerV2(ctx, directory, scope, shrunk, v2, 4096, nil, false, true); err == nil {
		rejected.Close()
		t.Fatal("changed physical v1 stream accepted")
	}
	broker, err = openEmbeddedRelayBrokerForOwnerV2(ctx, directory, scope, legacy, v2, 4096, nil, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if !broker.V2Ready() {
		t.Fatal("approved separate v2 stream missing")
	}
	if after, err := broker.Lookup(ctx, key); err != nil || after == nil || *after != *before {
		t.Fatalf("old backlog changed after F7: %+v, %v", after, err)
	}
	broker.Close()
	broker, err = openEmbeddedRelayBrokerForOwnerV2(ctx, directory, scope, legacy, v2, 4096, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	if after, err := broker.Lookup(ctx, key); err != nil || after == nil || *after != *before {
		t.Fatalf("old backlog changed after restart: %+v, %v", after, err)
	}
}

func TestStoppedRelayV2BrokerPrepareRequiresAdditiveHostStorageAndSurvivesRetry(t *testing.T) {
	ctx := t.Context()
	scope, legacy := testEmbeddedRelayBrokerConfig(t, "1")
	v2 := legacy
	var err error
	v2.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2.MaxRecords, v2.MaxBytes = 4, 64<<10
	first := relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 32, MaxReservedBytes: 32, MaxReservations: 1}
	_, firstBytes, err := first.Capacity(legacy.PayloadOverheadBytes, legacy.MarkerBytes)
	if err != nil {
		t.Fatal(err)
	}
	approved := relaypolicy.DeviceMailboxBudgetSplitApproval{PreviousV1: legacy, NextV1: legacy, V2: v2,
		MailboxBytes: legacy.MaxBytes + v2.MaxBytes, QueueMaxReservations: 6,
		QueueMaxRetainedReservations: 6, QueueMaxReservedBytes: 4096,
		FirstContactBytes: firstBytes, TotalStoreBytes: legacy.MaxBytes + v2.MaxBytes + firstBytes}
	approved.DecisionDigest, err = relaypolicy.DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	broker, err := openEmbeddedRelayBrokerForOwner(ctx, directory, scope, legacy, 4096, &first, true)
	if err != nil {
		t.Fatal(err)
	}
	key := relayJetStreamTestKey("old ciphertext across stopped F7")
	if err := broker.PutIfAbsent(ctx, key, []byte("old ciphertext"), time.Now().Add(time.Hour).Truncate(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	before, err := broker.Lookup(ctx, key)
	if err != nil || before == nil {
		t.Fatalf("old backlog: %+v, %v", before, err)
	}
	broker.Close()
	underfunded := approved
	underfunded.TotalStoreBytes--
	if err := prepareStoppedRelayV2Broker(ctx, directory, scope, underfunded, 4096, first); err == nil {
		t.Fatal("unsigned additional physical storage prepared")
	}
	for retry := 0; retry < 2; retry++ {
		if err := prepareStoppedRelayV2Broker(ctx, directory, scope, approved, 4096, first); err != nil {
			t.Fatalf("stopped broker prepare retry %d: %v", retry, err)
		}
	}
	broker, err = openEmbeddedRelayBrokerForOwnerV2(ctx, directory, scope, legacy, v2, 4096, &first, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	if after, err := broker.Lookup(ctx, key); err != nil || after == nil || *after != *before {
		t.Fatalf("old backlog changed after stopped F7: %+v, %v", after, err)
	}
}

func TestEmbeddedRelayBrokerV2QualifiedSplitReopensWithoutCapacityIncrease(t *testing.T) {
	ctx := t.Context()
	scope, legacy := testEmbeddedRelayBrokerConfig(t, "f")
	total := legacy.MaxBytes
	legacy.MaxBytes /= 2
	v2 := legacy
	var err error
	v2.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	broker, err := openEmbeddedRelayBrokerForOwnerV2(ctx, store, scope, legacy, v2, 4096, nil, true, true)
	if err != nil || !broker.V2Ready() || broker.backupMaxStoreBytes != total {
		t.Fatalf("qualified split = %v, ready=%t", err, broker != nil && broker.V2Ready())
	}
	broker.Close()
	reopened, err := openEmbeddedRelayBrokerForOwnerV2(ctx, store, scope, legacy, v2, 4096, nil, false, false)
	if err != nil || !reopened.V2Ready() {
		t.Fatalf("qualified restart = %v, ready=%t", err, reopened != nil && reopened.V2Ready())
	}
	reopened.Close()
	if legacyOnly, err := openEmbeddedRelayBroker(ctx, store, scope, legacy, 4096, false); err == nil {
		legacyOnly.Close()
		t.Fatal("legacy startup ignored the activated second stream")
	}
	missing, err := openEmbeddedRelayBrokerForOwnerV2(ctx, store, scope, legacy, v2, 4096, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := missing.jetstream.DeleteStream(ctx, v2.StreamID); err != nil {
		t.Fatal(err)
	}
	missing.Close()
	if incomplete, err := openEmbeddedRelayBrokerForOwnerV2(ctx, store, scope, legacy, v2, 4096, nil, false, false); err == nil {
		incomplete.Close()
		t.Fatal("qualified restart accepted a missing v2 stream")
	}
}

func TestEmbeddedVolatileRelayBrokerLiveDeliveryAndLoss(t *testing.T) {
	ctx := t.Context()
	fixtureScope, budget := testEmbeddedRelayBrokerConfig(t, "b")
	open := func() (*embeddedRelayBroker, relaypolicy.FriendCodeScope) {
		t.Helper()
		unscoped := budget
		unscoped.StreamID = ""
		broker, scope, err := createEmbeddedVolatileRelayBroker(ctx, fixtureScope.RelayID, unscoped, 4096, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(broker.Close)
		return broker, scope
	}
	if broker, _, err := createEmbeddedVolatileRelayBroker(ctx, fixtureScope.RelayID, budget, 4096, nil); !errors.Is(err, errEmbeddedRelayBroker) {
		if broker != nil {
			broker.Close()
		}
		t.Fatalf("volatile constructor accepted a previously scoped stream: %v", err)
	}
	broker, scope := open()
	if !embeddedRelayBrokerLocal(broker.server) {
		t.Fatal("volatile broker started a listener")
	}
	if info, err := broker.stream.Info(ctx); err != nil || info.Config.Storage != jetstream.MemoryStorage ||
		info.Config.MaxBytes != budget.MaxBytes || info.Config.MaxMsgs != budget.MaxRecords {
		t.Fatalf("unexpected volatile stream config: %+v (%v)", info, err)
	}
	request := relaySQLiteCheckpointRequest{
		Binding: relayHostBinding{Project: "pawtalk-" + strings.Repeat("a", 12), RelayID: scope.RelayID,
			Generation: scope.GenerationID, RuntimeID: strings.Repeat("b", 32)},
		Head:        relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64)},
		OperationID: strings.Repeat("e", 32), StateBinding: strings.Repeat("f", 64),
	}
	if name, err := relaypolicy.DeviceMailboxBrokerStreamID(scope); err != nil || name != broker.streamID || !request.valid() {
		t.Fatal("snapshot rejection requires a valid request for this stream")
	}
	if lease, err := broker.freezeRelayBrokerCheckpoint(ctx, request); lease != nil || !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("volatile broker exposed a snapshot: %v, %v", lease, err)
	}
	if lease, err := broker.freezeFinalRelayBrokerCheckpoint(ctx, request); lease != nil || !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("volatile broker exposed a final snapshot: %v, %v", lease, err)
	}
	key := relayJetStreamTestKey("ephemeral accepted envelope")
	pending := relayJetStreamTestKey("ephemeral pending envelope")
	expires := time.Now().Add(time.Minute).Truncate(time.Millisecond)
	ciphertext := []byte("ephemeral synthetic ciphertext to be delivered exactly")
	if err := broker.PutIfAbsent(ctx, key, ciphertext, expires); err != nil {
		t.Fatal(err)
	}
	if err := broker.PutIfAbsent(ctx, key, ciphertext, expires); err == nil {
		t.Fatal("a retry replaced the live packet")
	}
	row, err := broker.Lookup(ctx, key)
	if err != nil || row == nil || row.CiphertextDigest != sha256.Sum256(ciphertext) || !row.ExpiresAt.Equal(expires) {
		t.Fatalf("exact live packet unavailable: %+v (%v)", row, err)
	}
	if delivery, err := broker.Get(ctx, key, row.Sequence, int64(len(ciphertext))); err != nil ||
		delivery == nil || !bytes.Equal(delivery.Ciphertext, ciphertext) {
		t.Fatalf("could not fetch the volatile packet: %+v (%v)", delivery, err)
	}
	if err := broker.PutIfAbsent(ctx, pending, ciphertext, expires); err != nil {
		t.Fatal(err)
	}
	if err := broker.PutIfAbsent(ctx, relayJetStreamTestKey("record beyond limit"), ciphertext, expires); err == nil {
		t.Fatal("volatile stream accepted a third packet")
	}
	if err := filepath.WalkDir(broker.scratchDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		contents, err := os.ReadFile(path)
		if err == nil && bytes.Contains(contents, ciphertext) {
			t.Errorf("found the volatile packet in a JetStream metadata file: %s", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := broker.Delete(ctx, key, row.Sequence); err != nil {
			t.Fatalf("terminal fence did not accept the same cleanup at capacity: %v", err)
		}
		if err := broker.ConfirmAbsent(ctx, key, *row); err != nil {
			t.Fatal(err)
		}
	}
	if err := broker.PutIfAbsent(ctx, key, ciphertext, expires); err == nil {
		t.Fatal("terminal fence let an old packet reappear")
	}
	scratch := broker.scratchDir
	broker.Close()
	if _, err := os.Lstat(scratch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("gracefully closed volatile broker kept metadata scratch: %v", err)
	}
	if _, err := broker.Lookup(ctx, pending); !errors.Is(err, errEmbeddedRelayBroker) {
		t.Fatalf("closed volatile broker reported conclusive absence: %v", err)
	}
	replacement, replacementScope := open()
	if scope.RelayID != fixtureScope.RelayID || replacementScope.RelayID != scope.RelayID ||
		scope.GenerationID == replacementScope.GenerationID || replacement.streamID == broker.streamID {
		t.Fatalf("volatile recreation reused its old generation: %+v, %+v", scope, replacementScope)
	}
	if pendingRow, err := replacement.Lookup(ctx, pending); err != nil || pendingRow != nil {
		t.Fatalf("replacement generation retained undelivered data: %+v (%v)", pendingRow, err)
	}
}

func TestEmbeddedVolatileRelayBrokerBoundsCombinedMemory(t *testing.T) {
	ctx := t.Context()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "b")
	budget.StreamID, budget.MaxRecords, budget.MaxBytes = "", 10, 2500
	broker, _, err := createEmbeddedVolatileRelayBroker(ctx, scope.RelayID, budget, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Close)
	expires := time.Now().Add(time.Minute).Truncate(time.Millisecond)
	ciphertext := bytes.Repeat([]byte{0xa5}, 1500)
	if err := broker.PutIfAbsent(ctx, relayJetStreamTestKey("fits finite RAM"), ciphertext, expires); err != nil {
		t.Fatal(err)
	}
	if err := broker.PutIfAbsent(ctx, relayJetStreamTestKey("exhausted RAM"), ciphertext, expires); err == nil {
		t.Fatal("accepted a second packet when bytes, not records, are exhausted")
	}
	budget.MaxBytes = relayBrokerMemoryCeiling + 1
	if rejected, _, err := createEmbeddedVolatileRelayBroker(ctx, scope.RelayID, budget, 1500, nil); !errors.Is(err, errEmbeddedRelayBroker) {
		if rejected != nil {
			rejected.Close()
		}
		t.Fatalf("accepted a standalone RAM budget above the ceiling: %v", err)
	}
	budget.MaxBytes = relayBrokerMemoryCeiling
	first := &relaypolicy.FirstContactBrokerBudget{MaxEnvelopeBytes: 1500, MaxReservedBytes: 1500, MaxReservations: 1}
	if rejected, _, err := createEmbeddedVolatileRelayBroker(ctx, scope.RelayID, budget, 1500, first); !errors.Is(err, errEmbeddedRelayBroker) {
		if rejected != nil {
			rejected.Close()
		}
		t.Fatalf("accepted a combined RAM budget above the ceiling: %v", err)
	}
}

func TestEmbeddedRelayBrokerDurablePayloadAndTerminalMarker(t *testing.T) {
	ctx := t.Context()
	store := t.TempDir()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "b")
	open := func(allowCreate bool) *embeddedRelayBroker {
		t.Helper()
		broker, err := openEmbeddedRelayBroker(ctx, store, scope, budget, 4096, allowCreate)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(broker.Close)
		return broker
	}
	if broker, err := openEmbeddedRelayBroker(ctx, store, scope, budget, 4096, false); err == nil {
		broker.Close()
		t.Fatal("startup accepted a missing generation stream without create approval")
	}
	broker := open(true)
	if !embeddedRelayBrokerLocal(broker.server) {
		t.Fatal("Relay broker started a listener")
	}
	key := relayJetStreamTestKey("qualified test envelope")
	other := relayJetStreamTestKey("another exact envelope")
	expires := time.UnixMilli(1_800_000_123_000)
	ciphertext := []byte("synthetic ciphertext")
	if err := broker.PutIfAbsent(ctx, key, ciphertext, expires); err != nil {
		t.Fatal(err)
	}
	if err := broker.PutIfAbsent(ctx, key, []byte("different synthetic ciphertext"), expires); err == nil {
		t.Fatal("replaced an existing payload")
	}
	row, err := broker.Lookup(ctx, key)
	if err != nil || row == nil || row.CiphertextBytes != int64(len(ciphertext)) ||
		row.CiphertextDigest != sha256.Sum256(ciphertext) || !row.ExpiresAt.Equal(expires) {
		t.Fatalf("lookup did not verify exact payload metadata: %+v (%v)", row, err)
	}
	if err := broker.PutIfAbsent(ctx, other, ciphertext, expires); err != nil {
		t.Fatalf("fill the stream record budget: %v", err)
	}
	if err := broker.PutIfAbsent(ctx, relayJetStreamTestKey("over limit"), ciphertext, expires); err == nil {
		t.Fatal("accepted a third record beyond the generation budget")
	}
	broker.Close()
	if _, err := broker.Lookup(ctx, key); !errors.Is(err, errEmbeddedRelayBroker) {
		t.Fatalf("closed broker returned definitive absence: %v", err)
	}
	broker = open(false)
	if delivered, err := broker.Get(ctx, key, row.Sequence, int64(len(ciphertext))); err != nil || delivered == nil ||
		!bytes.Equal(delivered.Ciphertext, ciphertext) || !delivered.ExpiresAt.Equal(expires) {
		t.Fatalf("durable ciphertext did not reopen exactly: %+v (%v)", delivered, err)
	}
	for _, test := range []struct {
		key string
		max int64
	}{{other, int64(len(ciphertext))}, {key, 1}} {
		if _, err := broker.Get(ctx, test.key, row.Sequence, test.max); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeBrokerConflict) {
			t.Fatalf("Get did not reject changed address or budget: %v", err)
		}
	}
	if err := broker.Delete(ctx, other, row.Sequence); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeBrokerConflict) {
		t.Fatalf("Delete did not reject a changed address: %v", err)
	}
	if err := broker.Delete(ctx, key, row.Sequence); err != nil {
		t.Fatalf("terminal replacement at the stream record limit: %v", err)
	}
	if err := broker.ConfirmAbsent(ctx, key, *row); err != nil {
		t.Fatal(err)
	}
	broker.Close()
	broker = open(false)
	if err := broker.ConfirmAbsent(ctx, key, *row); err != nil {
		t.Fatalf("terminal fence did not survive reopen: %v", err)
	}
	bad := *row
	bad.CiphertextDigest[0] ^= 1
	if err := broker.ConfirmAbsent(ctx, key, bad); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeBrokerConflict) {
		t.Fatalf("confirmed absence for different bytes: %v", err)
	}
	if message, err := broker.Lookup(ctx, key); message != nil || err != nil {
		t.Fatalf("terminal marker was exposed as ciphertext: %v, %v", message, err)
	}
	if err := broker.PutIfAbsent(ctx, key, ciphertext, expires); err == nil {
		t.Fatal("terminal fence permitted a stale publication")
	}
}

func TestEmbeddedRelayBrokerNeverRecreatesUnobservedReservation(t *testing.T) {
	ctx := t.Context()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "c")
	broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), scope, budget, 4096, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Close)
	expires := time.UnixMilli(1_800_000_123_000)
	ciphertext := []byte("test ciphertext for an ambiguous publication")
	expected := relaypolicy.BrokerFriendRequest{CiphertextBytes: int64(len(ciphertext)), CiphertextDigest: sha256.Sum256(ciphertext), ExpiresAt: expires}
	key := relayJetStreamTestKey("ambiguous reservation")
	var wait sync.WaitGroup
	for range 4 {
		wait.Go(func() {
			if err := broker.ConfirmAbsent(ctx, key, expected); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if err := broker.PutIfAbsent(ctx, key, ciphertext, expires); err == nil {
		t.Fatal("allowed a publication that lost the terminal marker race")
	}
	if info, err := broker.stream.Info(ctx); err != nil || info.State.Msgs != 1 {
		t.Fatalf("expected one terminal marker after parallel cleanup: %+v (%v)", info, err)
	}
}

func TestEmbeddedRelayBrokerRejectsChangedScopeOrStreamPolicy(t *testing.T) {
	ctx := t.Context()
	store := t.TempDir()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "d")
	broker, err := openEmbeddedRelayBroker(ctx, store, scope, budget, 4096, true)
	if err != nil {
		t.Fatal(err)
	}
	broker.Close()
	otherScope, otherBudget := testEmbeddedRelayBrokerConfig(t, "e")
	if broker, err := openEmbeddedRelayBroker(ctx, store, otherScope, otherBudget, 4096, true); err == nil {
		broker.Close()
		t.Fatal("opened a foreign generation in the existing store")
	}
	wrongBudget := budget
	wrongBudget.MaxRecords--
	if broker, err := openEmbeddedRelayBroker(ctx, store, scope, wrongBudget, 4096, false); err == nil {
		broker.Close()
		t.Fatal("adopted an existing stream with different budget")
	}
	broker, err = openEmbeddedRelayBroker(ctx, store, scope, budget, 4096, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Close)
	info, err := broker.stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config := info.Config
	config.PersistMode = jetstream.AsyncPersistMode
	broker.Close()
	asyncStore := t.TempDir()
	createRelayBrokerTestStream(t, asyncStore, config)
	if broker, err := openEmbeddedRelayBroker(ctx, asyncStore, scope, budget, 4096, false); err == nil {
		broker.Close()
		t.Fatal("adopted asynchronous persistence despite SyncAlways")
	}
}

func createRelayBrokerTestStream(t *testing.T, directory string, config jetstream.StreamConfig) {
	t.Helper()
	server, err := natsserver.NewServer(&natsserver.Options{DontListen: true, NoSigs: true, JetStream: true, StoreDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer func() { server.Shutdown(); server.WaitForShutdown() }()
	if !server.ReadyForConnections(5 * time.Second) {
		t.Fatal("could not create test stream")
	}
	connection, err := nats.Connect(nats.DefaultURL, nats.InProcessServer(server), nats.NoReconnect())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	js, err := jetstream.New(connection)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateStream(t.Context(), config); err != nil {
		t.Fatal(err)
	}
}
