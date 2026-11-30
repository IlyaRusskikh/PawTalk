package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
