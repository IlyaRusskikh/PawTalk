package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"pawtalk/server/internal/relaypolicy"
)

const (
	durableCrashChild  = "pawtalk-relay-crash-child"
	durableCrashMarker = "relay-crash-fixture"
	durableCrashTest   = "TestDurableRelayMailboxSurvivesProcessCrash"
)

type durableCrashBroker struct {
	*embeddedRelayBroker
	phase string
	puts  int
}

func (broker *durableCrashBroker) PutIfAbsent(ctx context.Context, key string, ciphertext []byte, expires time.Time) error {
	broker.puts++
	if err := broker.embeddedRelayBroker.PutIfAbsent(ctx, key, ciphertext, expires); err != nil {
		return err
	}
	if broker.phase == "publish" {
		row, err := broker.Lookup(ctx, key)
		if err != nil || row == nil {
			return fmt.Errorf("real PubAck could not be verified: %v", err)
		}
		return durableCrashBarrier(ctx, broker.phase, key, row.Sequence)
	}
	return nil
}

func (broker *durableCrashBroker) ConfirmAbsent(ctx context.Context, key string, expected relaypolicy.BrokerFriendRequest) error {
	if err := broker.embeddedRelayBroker.ConfirmAbsent(ctx, key, expected); err != nil {
		return err
	}
	if broker.phase == "cleanup" {
		return durableCrashBarrier(ctx, broker.phase, key, expected.Sequence)
	}
	return nil
}

// The broker finishes each operation before the child stops at the barrier.
// The parent kills only that child, before the corresponding SQLite commit.
func durableCrashBarrier(ctx context.Context, phase, key string, sequence uint64) error {
	fmt.Printf("relay-test-cut %s %s %d\n", phase, key, sequence)
	<-ctx.Done()
	return ctx.Err()
}

func TestDurableRelayMailboxSurvivesProcessCrash(t *testing.T) {
	if args := flag.Args(); len(args) > 0 && args[0] == durableCrashChild {
		runDurableCrashChild(t, args[1:])
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "broker"), 0700); err != nil {
		t.Fatal(err)
	}
	nonce, err := randomHex(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, durableCrashMarker), []byte(nonce), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	clock := func() time.Time { return now }
	scope, budget, limits, envelope := durableCrashInputs(t, now)
	db := openDurableCrashDatabase(t, root)

	durableCrashTx(t, ctx, db, func(tx *sql.Tx) error {
		if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
			return err
		}
		if err := relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, budget); err != nil {
			return err
		}
		admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
		for _, binding := range []struct{ profile, grant string }{
			{envelope.SenderID, envelope.SenderGrantID}, {envelope.RecipientID, envelope.RecipientGrantID},
		} {
			if err := relaypolicy.IssueGrant(ctx, tx, now, admission, relaypolicy.GrantRequest{
				ID: binding.grant, ProfileID: binding.profile, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	key, originalSequence := killDurableCrashChild(t, ctx, root, nonce, now, "publish")
	db = openDurableCrashDatabase(t, root)
	broker := openDurableCrashBroker(t, ctx, root, scope, budget, false)
	var reservation relaypolicy.DeviceMailboxRecord
	durableCrashTx(t, ctx, db, func(tx *sql.Tx) error {
		var err error
		reservation, err = relaypolicy.ReadDeviceEnvelope(ctx, tx, scope, now, envelope.DeviceEnvelopeAddress)
		return err
	})
	if reservation.Sequence != 0 {
		t.Fatalf("sequence had committed before the real PubAck cut: %d", reservation.Sequence)
	}
	if _, err := relaypolicy.ReadPublishedDeviceEnvelope(ctx, broker, scope, reservation); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeNotPublished) {
		t.Fatalf("delivery authorized before sequence commit: %v", err)
	}
	counted := &durableCrashBroker{embeddedRelayBroker: broker}
	for range 2 {
		if sequence, err := relaypolicy.PublishDeviceEnvelope(ctx, db, counted, scope, clock, envelope); err != nil || sequence != originalSequence {
			t.Fatalf("retry lost the exact broker sequence: %d %v", sequence, err)
		}
	}
	if counted.puts != 0 {
		t.Fatalf("recovery published %d duplicate packets", counted.puts)
	}
	durableCrashTx(t, ctx, db, func(tx *sql.Tx) error {
		row, err := relaypolicy.ReadDeviceEnvelope(ctx, tx, scope, now, envelope.DeviceEnvelopeAddress)
		if err != nil {
			return err
		}
		payload, err := relaypolicy.ReadPublishedDeviceEnvelope(ctx, broker, scope, row)
		if err != nil || !bytes.Equal(payload, envelope.Ciphertext) {
			return fmt.Errorf("exact payload recovery failed: %v", err)
		}
		return relaypolicy.AcknowledgeDeviceEnvelope(ctx, tx, scope, row, sha256.Sum256(payload))
	})
	t.Log("PubAck cut preserved an unpublished reservation, then recovered the original sequence and bytes without publishing again")
	broker.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	removedKey, removedSequence := killDurableCrashChild(t, ctx, root, nonce, now, "cleanup")
	if removedKey != key || removedSequence != originalSequence {
		t.Fatal("cleanup crash did not address the original packet")
	}
	db = openDurableCrashDatabase(t, root)
	defer db.Close()
	broker = openDurableCrashBroker(t, ctx, root, scope, budget, false)
	defer broker.Close()
	if item, err := broker.Lookup(ctx, key); item != nil || err != nil {
		t.Fatalf("payload survived confirmed removal: %+v %v", item, err)
	}
	other := envelope
	other.EnvelopeID = "other-envelope"
	durableCrashTx(t, ctx, db, func(tx *sql.Tx) error {
		acked, err := relaypolicy.DeviceEnvelopeAcknowledged(ctx, tx, scope, envelope.DeviceEnvelopeKey)
		if err != nil || !acked {
			return fmt.Errorf("receiver ACK lost: %v", err)
		}
		if _, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, scope, now, limits, other); !errors.Is(err, relaypolicy.ErrDeviceMailboxFull) {
			return fmt.Errorf("quota released before cleanup transaction: %v", err)
		}
		return nil
	})
	for _, want := range []int{1, 0} {
		if cleaned, err := relaypolicy.ReconcileDeviceMailbox(ctx, db, broker, scope, now, 4); err != nil || cleaned != want {
			t.Fatalf("unexpected cleanup after crash: %d %v", cleaned, err)
		}
	}
	if err := broker.PutIfAbsent(ctx, key, envelope.Ciphertext, envelope.ExpiresAt); err == nil {
		t.Fatal("stale publish resurrected a terminally removed packet")
	}
	durableCrashTx(t, ctx, db, func(tx *sql.Tx) error {
		_, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, scope, now, limits, other)
		return err
	})
	t.Log("Broker removal cut preserved the device ACK and reserved quota; reconciliation released once and rejected stale publication")
}

func durableCrashInputs(t *testing.T, now time.Time) (relaypolicy.FriendCodeScope, relaypolicy.DeviceMailboxBrokerBudget,
	relaypolicy.FriendRequestQueueLimits, relaypolicy.DeviceEnvelope) {
	scope, budget := testEmbeddedRelayBrokerConfig(t, "b")
	return scope, budget, relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 4096, MaxReservedBytes: 4096,
		MaxReservations: 1, MaxRetainedReservations: 2, DeviceBrokerBudget: &budget}, relaypolicy.DeviceEnvelope{
		DeviceEnvelopeAddress: relaypolicy.DeviceEnvelopeAddress{DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{
			SenderID: "sender", SenderDeviceID: "sender-device", EnvelopeID: "test-envelope",
		}, RecipientID: "recipient", RecipientDeviceID: "recipient-device"},
		SenderGrantID: "sender-grant", RecipientGrantID: "recipient-grant", ExpiresAt: now.Add(5 * time.Minute),
		Ciphertext: []byte("synthetic opaque mailbox bytes for process crash acceptance"),
	}
}

func openDurableCrashDatabase(t *testing.T, root string) *sql.DB {
	t.Helper()
	store, err := openMembershipStore(filepath.Join(root, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.db.Close() })
	return store.db
}

func openDurableCrashBroker(t *testing.T, ctx context.Context, root string, scope relaypolicy.FriendCodeScope,
	budget relaypolicy.DeviceMailboxBrokerBudget, create bool) *embeddedRelayBroker {
	t.Helper()
	broker, err := openEmbeddedRelayBroker(ctx, filepath.Join(root, "broker"), scope, budget, 4096, create)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Close)
	info, err := broker.stream.Info(ctx)
	if err != nil || info.Config.Storage != jetstream.FileStorage || !embeddedRelayBrokerLocal(broker.server) {
		t.Fatal("real broker not configured as local FileStorage", err)
	}
	return broker
}

func durableCrashTx(t *testing.T, ctx context.Context, db *sql.DB, work func(*sql.Tx) error) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = work(tx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func runDurableCrashChild(t *testing.T, args []string) {
	if len(args) != 4 || (args[0] != "publish" && args[0] != "cleanup") || !filepath.IsAbs(args[1]) || !validHexID(args[2], 64) {
		t.Fatal("invalid private Relay crash test arguments")
	}
	phase, root, nonce := args[0], args[1], args[2]
	stamp, err := strconv.ParseInt(args[3], 10, 64)
	if err != nil || stamp <= 0 {
		t.Fatal("invalid private Relay crash test clock")
	}
	dir, err := os.Lstat(root)
	if err != nil || !dir.IsDir() || !strings.HasPrefix(filepath.Base(filepath.Dir(root)), durableCrashTest) {
		t.Fatal("invalid private Relay crash test directory")
	}
	for _, name := range []string{durableCrashMarker, membershipDatabaseFile} {
		file, err := os.Lstat(filepath.Join(root, name))
		if err != nil || !file.Mode().IsRegular() {
			t.Fatalf("Relay crash test file %s missing or invalid", name)
		}
	}
	marker, err := os.ReadFile(filepath.Join(root, durableCrashMarker))
	if err != nil || string(marker) != nonce {
		t.Fatal("Relay crash test marker does not match the parent")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	now := time.UnixMilli(stamp).UTC()
	scope, budget, limits, envelope := durableCrashInputs(t, now)
	db := openDurableCrashDatabase(t, root)
	broker := openDurableCrashBroker(t, ctx, root, scope, budget, phase == "publish")
	cut := &durableCrashBroker{embeddedRelayBroker: broker, phase: phase}
	if phase == "publish" {
		durableCrashTx(t, ctx, db, func(tx *sql.Tx) error {
			_, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, scope, now, limits, envelope)
			return err
		})
		_, err = relaypolicy.PublishDeviceEnvelope(ctx, db, cut, scope, func() time.Time { return now }, envelope)
	} else {
		_, err = relaypolicy.ReconcileDeviceMailbox(ctx, db, cut, scope, now, 4)
	}
	t.Fatalf("child continued beyond the %s crash point: %v", phase, err)
}

func killDurableCrashChild(t *testing.T, ctx context.Context, root, nonce string, now time.Time, phase string) (string, uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, binary, "-test.run=^"+durableCrashTest+"$", "--", durableCrashChild,
		phase, root, nonce, strconv.FormatInt(now.UnixMilli(), 10))
	hideWindow(command)
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()

	scan := bufio.NewScanner(output)
	var transcript bytes.Buffer
	for scan.Scan() {
		line := scan.Text()
		fmt.Fprintln(&transcript, line)
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] != "relay-test-cut" || fields[1] != phase || !validHexID(fields[2], 64) {
			continue
		}
		sequence, parseErr := strconv.ParseUint(fields[3], 10, 64)
		if parseErr != nil || sequence == 0 {
			t.Fatalf("invalid %s crash sequence: %q", phase, fields[3])
		}
		if err := command.Process.Kill(); err != nil {
			t.Fatalf("terminate Relay at %s crash point: %v", phase, err)
		}
		var exit *exec.ExitError
		if err := command.Wait(); !errors.As(err, &exit) || ctx.Err() != nil {
			t.Fatalf("child did not terminate at %s crash point: %v (%v): %s", phase, err, ctx.Err(), &stderr)
		}
		return fields[2], sequence
	}
	waitErr := command.Wait()
	t.Fatalf("child missed %s crash point: scan %v, wait %v\n%s%s", phase, scan.Err(), waitErr, &transcript, &stderr)
	return "", 0
}
