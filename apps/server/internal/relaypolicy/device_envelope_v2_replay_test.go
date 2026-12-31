package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDeviceEnvelopeV2ReplayTombstoneAndDurableFloor(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	issued := f.now.Truncate(time.Millisecond)
	key := DeviceEnvelopeKey{SenderID: f.envelope.SenderID, SenderDeviceID: f.envelope.SenderDeviceID,
		EnvelopeID: DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", issued.UnixMilli()) + strings.Repeat("a", 40)}
	expires := issued.Add(time.Hour)
	check := func(now time.Time, want error) {
		t.Helper()
		err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			return CheckDeviceEnvelopeV2New(t.Context(), tx, f.scope, key, now, expires)
		})
		if !errors.Is(err, want) {
			t.Fatalf("new ID at %s = %v, want %v", now, err, want)
		}
	}
	check(issued, nil)
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return RecordDeviceEnvelopeV2Retirement(t.Context(), tx, f.scope, key)
	}); err != nil {
		t.Fatal(err)
	}
	check(issued, ErrDeviceEnvelopeConflict)
	advance := func(now time.Time) int64 {
		t.Helper()
		var floor int64
		if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			var err error
			floor, err = AdvanceDeviceEnvelopeV2Floor(t.Context(), tx, f.scope, key.SenderID, key.SenderDeviceID, now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return floor
	}
	if got := advance(issued.Add(DeviceEnvelopeV2ReplayHorizon - time.Millisecond)); got != 0 {
		t.Fatalf("compacted before maximum replay horizon: %d", got)
	}
	if got := advance(issued.Add(DeviceEnvelopeV2ReplayHorizon)); got != issued.UnixMilli() {
		t.Fatalf("floor = %d, want %d", got, issued.UnixMilli())
	}
	// An intentionally rolled-back clock cannot reissue an ID compacted out
	// of the exact tombstone table.
	check(issued, ErrDeviceEnvelopeConflict)
	var tombstones int
	if err := f.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM relay_device_mailbox_v2_retired`).Scan(&tombstones); err != nil || tombstones != 0 {
		t.Fatalf("compaction retained %d exact tombstones: %v", tombstones, err)
	}
}

func TestDeviceEnvelopeV2ReplayIssueAndExpiryBounds(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	now := f.now.Truncate(time.Millisecond)
	check := func(issue time.Time, expiry time.Time, want error) {
		t.Helper()
		key := DeviceEnvelopeKey{SenderID: f.envelope.SenderID, SenderDeviceID: f.envelope.SenderDeviceID,
			EnvelopeID: DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", issue.UnixMilli()) + strings.Repeat("b", 40)}
		err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			return CheckDeviceEnvelopeV2New(t.Context(), tx, f.scope, key, now, expiry)
		})
		if !errors.Is(err, want) {
			t.Fatalf("issue %s expiry %s: %v, want %v", issue, expiry, err, want)
		}
	}
	check(now, now.Add(time.Minute), nil)
	check(now.Add(deviceEnvelopeV2FutureSkew+time.Millisecond), now.Add(time.Hour), ErrDeviceEnvelopeUnavailable)
	check(now.Add(-time.Hour), now.Add(DeviceEnvelopeV2ReplayHorizon), ErrDeviceEnvelopeUnavailable)
}

func TestDeviceEnvelopeV2RetirementKeepsExactAckedRetryUntilExpiry(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	provisionTestDeviceBrokerBudget(t, f, nil)
	provisionTestDeviceBrokerSplit(t, &f)
	issued := f.now.Truncate(time.Millisecond)
	f.envelope.EnvelopeID = DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", issued.UnixMilli()) + strings.Repeat("c", 40)
	f.envelope.ExpiresAt = issued.Add(time.Hour)
	f.envelope.Ciphertext = []byte("encrypted and acknowledged")
	f.reserve(t, f.envelope, nil)
	ctx := t.Context()
	var record DeviceMailboxRecord
	if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		args := []any{f.scope.RelayID, f.scope.GenerationID, f.envelope.SenderID,
			f.envelope.SenderDeviceID, f.envelope.EnvelopeID}
		if _, err := tx.ExecContext(ctx, `UPDATE relay_device_mailbox SET broker_sequence = 1
			WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`, args...); err != nil {
			return err
		}
		for _, table := range []string{"relay_device_mailbox_ack", "relay_device_mailbox_released"} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+
				` (relay_id, generation_id, sender_id, sender_device_id, envelope_id) VALUES (?, ?, ?, ?, ?)`, args...); err != nil {
				return err
			}
		}
		var err error
		record, err = lookupDeviceEnvelope(ctx, tx, f.scope, DeviceEnvelopeAddress{DeviceEnvelopeKey: f.envelope.DeviceEnvelopeKey})
		if err != nil {
			return err
		}
		return PrepareDeviceEnvelopeV2Retirement(ctx, tx, f.scope, record, issued)
	}); err != nil {
		t.Fatal(err)
	}
	if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		args := []any{f.scope.RelayID, f.scope.GenerationID, record.SenderID,
			record.SenderDeviceID, record.EnvelopeID}
		if _, err := tx.ExecContext(ctx, `DELETE FROM relay_device_mailbox_ack
			WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`, args...); err != nil {
			return err
		}
		if err := FinishDeviceEnvelopeV2Retirement(ctx, tx, f.scope, record, issued); !errors.Is(err, ErrDeviceMailboxJournal) {
			t.Fatalf("retired a once-acknowledged envelope after its ACK disappeared: %v", err)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO relay_device_mailbox_ack
			(relay_id, generation_id, sender_id, sender_device_id, envelope_id) VALUES (?, ?, ?, ?, ?)`, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// This represents a successful exact v2 terminal marker deletion and
	// subsequent independent broker absence check.
	if err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		return FinishDeviceEnvelopeV2Retirement(ctx, tx, f.scope, record, issued)
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.reserve(t, f.envelope, nil); got != record {
		t.Fatalf("exact retry changed acknowledged reservation: %+v, want %+v", got, record)
	}
	var slots, retired, intents int
	if err := f.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM relay_device_mailbox_broker_slots_v2),
		(SELECT COUNT(*) FROM relay_device_mailbox_v2_retired),
		(SELECT COUNT(*) FROM relay_device_mailbox_v2_retire_intent)`).Scan(&slots, &retired, &intents); err != nil || slots != 0 || retired != 1 || intents != 0 {
		t.Fatalf("retirement slots=%d retired=%d intents=%d: %v", slots, retired, intents, err)
	}
}

func TestDeviceEnvelopeV2MaintenanceCompactsOnlyAfterMaximumReplayHorizon(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	issued := f.now.Truncate(time.Millisecond)
	key := DeviceEnvelopeKey{SenderID: f.envelope.SenderID, SenderDeviceID: f.envelope.SenderDeviceID,
		EnvelopeID: DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", issued.UnixMilli()) + strings.Repeat("f", 40)}
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return RecordDeviceEnvelopeV2Retirement(t.Context(), tx, f.scope, key)
	}); err != nil {
		t.Fatal(err)
	}
	if done, err := CompactOneDeviceEnvelopeV2Floor(t.Context(), f.db, f.scope,
		issued.Add(DeviceEnvelopeV2ReplayHorizon-time.Millisecond)); err != nil || done {
		t.Fatalf("compacted before horizon: %t, %v", done, err)
	}
	if done, err := CompactOneDeviceEnvelopeV2Floor(t.Context(), f.db, f.scope,
		issued.Add(DeviceEnvelopeV2ReplayHorizon)); err != nil || !done {
		t.Fatalf("failed to compact at horizon: %t, %v", done, err)
	}
	if done, err := CompactOneDeviceEnvelopeV2Floor(t.Context(), f.db, f.scope,
		issued.Add(DeviceEnvelopeV2ReplayHorizon)); err != nil || done {
		t.Fatalf("recompacted already removed tombstone: %t, %v", done, err)
	}
}
