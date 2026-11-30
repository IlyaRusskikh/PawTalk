//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type testAggregateRelayBroker struct {
	*relayFriendRequestTestBroker
	gate        *relayAuthorityGate
	request     relaySQLiteCheckpointRequest
	mutation    sync.Mutex
	trace       []string
	invalidated bool
	oversized   bool
	afterVerify func()
}

type testAggregateBrokerSnapshot struct {
	Key       string
	Cipher    []byte
	Sequence  uint64
	ExpiresMS int64
}

func (broker *testAggregateRelayBroker) freezeRelayBrokerCheckpoint(ctx context.Context,
	request relaySQLiteCheckpointRequest) (relayFrozenBrokerCheckpoint, error) {
	if request != broker.request {
		return nil, errRelayAggregateCheckpointInvalid
	}
	if fence := broker.gate.runtime.store.relayEffectFence(); fence.TryLock() {
		fence.Unlock()
		return nil, errRelayAggregateCheckpointInvalid
	}
	broker.mutation.Lock()
	broker.trace = append(broker.trace, "freeze")
	return broker, ctx.Err()
}

func (broker *testAggregateRelayBroker) requireCurrent(ctx context.Context) error {
	if broker.invalidated {
		return errRelayAggregateCheckpointInvalid
	}
	broker.trace = append(broker.trace, "current")
	return ctx.Err()
}

func (broker *testAggregateRelayBroker) writeSnapshot(_ context.Context, writer io.Writer) error {
	broker.trace = append(broker.trace, "write")
	if broker.oversized {
		// Also exercise a provider that accidentally swallows the write error.
		_, _ = writer.Write(make([]byte, 8192))
		return nil
	}
	var image testAggregateBrokerSnapshot
	if broker.record != nil {
		image = testAggregateBrokerSnapshot{Key: broker.key, Cipher: broker.bytes, Sequence: broker.record.Sequence,
			ExpiresMS: broker.record.ExpiresAt.UnixMilli()}
	}
	return json.NewEncoder(writer).Encode(image)
}

func (broker *testAggregateRelayBroker) verifySnapshot(ctx context.Context, ledger *sql.Tx, reader io.Reader) error {
	broker.trace = append(broker.trace, "verify")
	// The deployed broker will need its own autonomous-retention fence. This
	// in-memory broker models that separate writer with a real mutex.
	if broker.mutation.TryLock() {
		broker.mutation.Unlock()
		return errRelayAggregateCheckpointInvalid
	}
	if fence := broker.gate.runtime.store.relayEffectFence(); fence.TryLock() {
		fence.Unlock()
		return errRelayAggregateCheckpointInvalid
	}
	var image testAggregateBrokerSnapshot
	if err := json.NewDecoder(reader).Decode(&image); err != nil {
		return err
	}
	scope := broker.gate.authority.scope
	var count int
	if err := ledger.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_device_mailbox WHERE relay_id=? AND generation_id=?`,
		scope.RelayID, scope.GenerationID).Scan(&count); err != nil {
		return err
	}
	if broker.record == nil {
		if count != 0 || image.Sequence != 0 {
			return errRelayAggregateCheckpointInvalid
		}
	} else {
		var sequence uint64
		var length, expiry int64
		var digest []byte
		if err := ledger.QueryRowContext(ctx, `SELECT broker_sequence,ciphertext_bytes,ciphertext_digest,expires_at_ms
			FROM relay_device_mailbox WHERE relay_id=? AND generation_id=?`, scope.RelayID, scope.GenerationID).
			Scan(&sequence, &length, &digest, &expiry); err != nil {
			return err
		}
		hash := sha256.Sum256(image.Cipher)
		if count != 1 || image.Key != broker.key || image.Sequence != sequence || image.ExpiresMS != expiry ||
			length != int64(len(image.Cipher)) || !bytes.Equal(digest, hash[:]) {
			return errRelayAggregateCheckpointInvalid
		}
	}
	if broker.afterVerify != nil {
		broker.afterVerify()
	}
	return nil
}

func (broker *testAggregateRelayBroker) close() error {
	broker.trace = append(broker.trace, "close")
	broker.mutation.Unlock()
	if broker.invalidated {
		return errRelayAggregateCheckpointInvalid
	}
	return nil
}

type testFinalAggregateRelayBroker struct {
	*testAggregateRelayBroker
	failClose, failRetire bool
}

func (broker *testFinalAggregateRelayBroker) freezeFinalRelayBrokerCheckpoint(ctx context.Context,
	request relaySQLiteCheckpointRequest) (relayFinalFrozenBrokerCheckpoint, error) {
	lease, err := broker.freezeRelayBrokerCheckpoint(ctx, request)
	if lease == nil {
		return nil, err
	}
	return broker, err
}

func (broker *testFinalAggregateRelayBroker) close() error {
	if broker.failClose {
		broker.trace = append(broker.trace, "close-failed")
		return errRelayAggregateCheckpointInvalid
	}
	return broker.testAggregateRelayBroker.close()
}

func (broker *testFinalAggregateRelayBroker) retire() error {
	broker.trace = append(broker.trace, "retire")
	broker.mutation.Unlock()
	if broker.failRetire {
		return errRelayAggregateCheckpointInvalid
	}
	return nil
}

func TestRelayAggregateFinalCheckpointRetiresOnAmbiguousCompletion(t *testing.T) {
	for _, mode := range []string{"host failed after receipt", "broker continuity lost", "broker failed to resume"} {
		t.Run(mode, func(t *testing.T) {
			fixture, mailbox, broker, request, staging := testRelayAggregateCheckpoint(t)
			mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker, failClose: mode == "broker failed to resume"}
			called := false
			_, err := mailbox.captureAggregateRelayCheckpoint(t.Context(), staging, request, 1024,
				func(_ context.Context, receipt relayAggregateCheckpoint, requireCurrent func() error) error {
					called = true
					if receipt.relaySQLiteCheckpointRequest != request || requireCurrent() != nil {
						return errors.New("bad checkpoint reached caller")
					}
					switch mode {
					case "host failed after receipt":
						return errRelayAggregateCheckpointInvalid
					case "broker continuity lost":
						broker.invalidated = true
					}
					return nil
				})
			if !called || !errors.Is(err, errRelayAggregateCheckpointInvalid) ||
				broker.trace[len(broker.trace)-1] != "retire" || !fixture.gate.runtime.closed {
				t.Fatalf("unsafe final capture failure: called=%t err=%v trace=%v", called, err, broker.trace)
			}
			if _, err := staging.Stat("checkpoint-" + request.OperationID); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failure kept staged files available: %v", err)
			}
			fence := fixture.gate.runtime.store.relayEffectFence()
			if !fence.TryLock() {
				t.Fatal("retiring Relay blocked the Community owner")
			}
			fence.Unlock()
		})
	}
}

func TestRelayAggregateFinalCheckpointBoundsWaitingForTheRoomWriter(t *testing.T) {
	fixture, mailbox, broker, request, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	fence := fixture.gate.runtime.store.relayEffectFence()
	fence.Lock()
	defer fence.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Millisecond)
	defer cancel()
	called := false
	_, err := mailbox.captureAggregateRelayCheckpoint(ctx, staging, request, 1024,
		func(context.Context, relayAggregateCheckpoint, func() error) error {
			called = true
			return nil
		})
	if !errors.Is(err, context.DeadlineExceeded) || called || len(broker.trace) != 0 {
		t.Fatalf("blocked writer allowed checkpoint: called=%t err=%v trace=%v", called, err, broker.trace)
	}
	for _, stripe := range mailbox.attachments.effects {
		if len(stripe) != 0 {
			t.Fatal("deadline retained an attachment effect stripe")
		}
	}
}

func testRelayAggregateCheckpoint(t *testing.T) (*managedAttachmentTestFixture, relayDeviceMailbox, *testAggregateRelayBroker,
	relaySQLiteCheckpointRequest, *os.Root) {
	t.Helper()
	fixture, attachments, request, staging, _ := testRelayAttachmentCheckpoint(t)
	broker := &testAggregateRelayBroker{relayFriendRequestTestBroker: &relayFriendRequestTestBroker{},
		gate: fixture.gate, request: request}
	return fixture, relayDeviceMailbox{gate: fixture.gate, broker: broker, attachments: attachments,
			authorize: authorizeStoredRelayDirectRoute, maxTTL: time.Minute,
			limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2}},
		broker, request, staging
}

func TestRelayAggregateCheckpointStagesOneFrozenLedgerAndQueue(t *testing.T) {
	fixture, mailbox, broker, request, staging := testRelayAggregateCheckpoint(t)
	ctx := t.Context()
	body := []byte("attachment bound to synthetic queue ciphertext")
	record := reserveTestCheckpointAttachment(t, fixture, mailbox.attachments, body)
	if _, err := mailbox.attachments.upload(ctx, fixture.binding, fixture.senderToken, record.ID, int64(len(body)), attachmentTestBody(bytes.NewReader(body))); err != nil {
		t.Fatal(err)
	}
	if _, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, relayDeviceSubmission{
		RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
		EnvelopeID: strings.Repeat("b", 64), ExpiresAt: record.Request.ExpiresAt,
		Ciphertext: []byte("synthetic real publication"), AttachmentIDs: [][32]byte{record.ID},
	}); err != nil {
		t.Fatal(err)
	}
	const maxBrokerBytes = 1024
	proof, err := mailbox.produceAggregateRelayCheckpoint(ctx, staging, request, maxBrokerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(broker.trace, ","); got != "freeze,current,write,verify,current,close" {
		t.Fatalf("wrong freeze order: %s", got)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, request, proof, fixture.gate.secret, maxBrokerBytes); err != nil {
		t.Fatal(err)
	}
	if len(proof.Attachments.Files) != 1 || proof.BrokerSize <= 0 {
		t.Fatal("aggregate did not cover all components")
	}
	mixed := proof
	mixed.Attachments.OperationID = strings.Repeat("5", 32)
	if err := verifyAggregateRelayCheckpoint(ctx, staging, request, mixed, fixture.gate.secret, maxBrokerBytes); !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("mixed component operation accepted: %v", err)
	}
	path := filepath.Join("checkpoint-"+request.OperationID, relayBrokerCheckpointFile)
	if err := staging.WriteFile(path, bytes.Repeat([]byte("x"), int(proof.BrokerSize)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAggregateRelayCheckpoint(ctx, staging, request, proof, fixture.gate.secret, maxBrokerBytes); !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("tampered queue snapshot accepted: %v", err)
	}
	// A perfectly frozen queue may already disagree with SQLite. With an
	// exact published ledger row and missing broker bytes, the provider must
	// refuse to attest its snapshot even though nothing changes during copy.
	request.OperationID = strings.Repeat("8", 32)
	broker.request = request
	broker.record, broker.bytes = nil, nil
	if _, err := mailbox.produceAggregateRelayCheckpoint(ctx, staging, request, maxBrokerBytes); !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("snapshot omitted a published queue item: %v", err)
	}
}

func TestRelayAggregateCheckpointDeniesUnsupportedBrokerWithoutStaging(t *testing.T) {
	_, mailbox, broker, request, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = broker.relayFriendRequestTestBroker
	if _, err := mailbox.produceAggregateRelayCheckpoint(t.Context(), staging, request, 1024); !errors.Is(err, errRelayAggregateCheckpointInvalid) {
		t.Fatalf("accepted broker without freeze capability: %v", err)
	}
	if _, err := staging.Stat("checkpoint-" + request.OperationID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed checkpoint left staging: %v", err)
	}
}

func TestRelayAggregateCheckpointDiscardsFailureAndReleasesFreeze(t *testing.T) {
	for _, scenario := range []string{"oversized", "broker mutation", "host proof expiry"} {
		t.Run(scenario, func(t *testing.T) {
			fixture, mailbox, broker, request, staging := testRelayAggregateCheckpoint(t)
			switch scenario {
			case "oversized":
				broker.oversized = true
			case "broker mutation":
				broker.afterVerify = func() { broker.invalidated = true }
			case "host proof expiry":
				broker.afterVerify = func() { fixture.now = fixture.now.Add(relayHostObservationMaxMillis * time.Millisecond) }
			}
			if _, err := mailbox.produceAggregateRelayCheckpoint(t.Context(), staging, request, 1024); err == nil {
				t.Fatal("failed snapshot produced an aggregate seal")
			}
			if _, err := staging.Stat("checkpoint-" + request.OperationID); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed snapshot left staging files: %v", err)
			}
			if broker.trace[len(broker.trace)-1] != "close" || !broker.mutation.TryLock() {
				t.Fatalf("failed snapshot retained broker freeze: %v", broker.trace)
			}
			broker.mutation.Unlock()
		})
	}
}
