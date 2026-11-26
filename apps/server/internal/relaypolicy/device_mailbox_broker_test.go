package relaypolicy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"math"
	"testing"
	"time"
)

func (fixture deviceMailboxFixture) clock() time.Time { return fixture.now }

func (fixture deviceMailboxFixture) row(t *testing.T, sequence uint64) DeviceMailboxRecord {
	t.Helper()
	row := fixture.read(t, fixture.envelope.DeviceEnvelopeAddress, nil)
	if row.Sequence != sequence {
		t.Fatalf("mailbox sequence = %d, want %d", row.Sequence, sequence)
	}
	return row
}

func TestDeviceEnvelopeBrokerRequiresCommittedExactDeviceReservation(t *testing.T) {
	fixture := newDeviceMailboxFixture(t)
	ctx := t.Context()
	rollback := errors.New("synthetic rolled-back reservation")
	err := grantTxn(ctx, fixture.db, func(tx *sql.Tx) error {
		if _, err := ReserveDeviceEnvelope(ctx, tx, fixture.scope, fixture.now, fixture.limits, fixture.envelope); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("reserve = %v, want rollback", err)
	}
	broker := &publicationTestBroker{}
	if seq, err := PublishDeviceEnvelope(ctx, fixture.db, broker, fixture.scope, fixture.clock, fixture.envelope); seq != 0 ||
		!errors.Is(err, ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("publication without reservation = %d, %v", seq, err)
	}
	fixture.reserve(t, fixture.envelope, nil)
	for _, change := range []struct {
		mutate func(*DeviceEnvelope)
		want   error
	}{
		{func(envelope *DeviceEnvelope) { envelope.RecipientDeviceID = "other-device" }, ErrDeviceEnvelopeUnavailable},
		{func(envelope *DeviceEnvelope) { envelope.SenderDeviceID = "other-device" }, ErrDeviceEnvelopeUnavailable},
		{func(envelope *DeviceEnvelope) { envelope.SenderGrantID = "other-grant" }, ErrDeviceEnvelopeConflict},
		{func(envelope *DeviceEnvelope) { envelope.RecipientGrantID = "other-grant" }, ErrDeviceEnvelopeConflict},
		{func(envelope *DeviceEnvelope) { envelope.ExpiresAt = envelope.ExpiresAt.Add(time.Millisecond) }, ErrDeviceEnvelopeConflict},
		{func(envelope *DeviceEnvelope) { envelope.Ciphertext = envelope.Ciphertext[1:] }, ErrDeviceEnvelopeConflict},
		{func(envelope *DeviceEnvelope) { envelope.Ciphertext[0] ^= 1 }, ErrDeviceEnvelopeConflict},
	} {
		envelope := fixture.envelope
		envelope.Ciphertext = bytes.Clone(envelope.Ciphertext)
		change.mutate(&envelope)
		if seq, err := PublishDeviceEnvelope(ctx, fixture.db, broker, fixture.scope, fixture.clock, envelope); seq != 0 ||
			!errors.Is(err, change.want) {
			t.Fatalf("publication with substituted envelope facts = %d, %v; want %v", seq, err, change.want)
		}
	}
	if broker.lookups != 0 || broker.puts != 0 {
		t.Fatalf("invalid reservations reached broker: lookups=%d puts=%d", broker.lookups, broker.puts)
	}
	fixture.row(t, 0)
}

func TestDeviceEnvelopeBrokerReconcilesUncertainAckAndJournalSave(t *testing.T) {
	fixture := newDeviceMailboxFixture(t)
	fixture.reserve(t, fixture.envelope, nil)
	ctx := t.Context()
	unknown := errors.New("synthetic uncertain lookup")
	ackLost := errors.New("synthetic lost broker acknowledgement")
	broker := &publicationTestBroker{lookupErrors: map[int]error{1: unknown, 3: unknown}, putError: ackLost}
	publish := func() (uint64, error) {
		return PublishDeviceEnvelope(ctx, fixture.db, broker, fixture.scope, fixture.clock, fixture.envelope)
	}

	if seq, err := publish(); seq != 0 || !errors.Is(err, unknown) || broker.puts != 0 {
		t.Fatalf("uncertain initial lookup published: %d, %v, puts=%d", seq, err, broker.puts)
	}
	if seq, err := publish(); seq != 0 || !errors.Is(err, ErrDeviceEnvelopeBrokerPending) || !errors.Is(err, ackLost) ||
		broker.puts != 1 || !bytes.Equal(broker.ciphertext, fixture.envelope.Ciphertext) ||
		!broker.stored.ExpiresAt.Equal(fixture.envelope.ExpiresAt) {
		t.Fatalf("ambiguous accept = %d, %v, puts=%d", seq, err, broker.puts)
	}
	fixture.row(t, 0)
	if _, err := fixture.db.ExecContext(ctx, `CREATE TRIGGER block_publish BEFORE UPDATE OF broker_sequence ON relay_device_mailbox
		BEGIN SELECT RAISE(ABORT, 'synthetic interrupted sequence save'); END`); err != nil {
		t.Fatal(err)
	}
	if seq, err := publish(); seq != 0 || err == nil || broker.puts != 1 {
		t.Fatalf("failed sequence save changed acceptance: %d, %v, puts=%d", seq, err, broker.puts)
	}
	fixture.row(t, 0)
	if _, err := fixture.db.ExecContext(ctx, `DROP TRIGGER block_publish`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if seq, err := publish(); seq != 41 || err != nil || broker.puts != 1 {
			t.Fatalf("reconciled publication = %d, %v, puts=%d", seq, err, broker.puts)
		}
	}
	fixture.row(t, 41)

	broker.stored.Sequence++
	if seq, err := publish(); seq != 0 || !errors.Is(err, ErrDeviceEnvelopeBrokerConflict) || broker.puts != 1 {
		t.Fatalf("substituted publication = %d, %v, puts=%d", seq, err, broker.puts)
	}
	broker.stored = nil
	if seq, err := publish(); seq != 0 || !errors.Is(err, ErrDeviceEnvelopeBrokerMissing) || broker.puts != 1 {
		t.Fatalf("missing committed publication = %d, %v, puts=%d", seq, err, broker.puts)
	}
	fixture.row(t, 41)
}

func TestDeviceEnvelopeBrokerRechecksGrantsBeforePutAndSequenceCommit(t *testing.T) {
	for _, test := range []struct {
		name   string
		staged bool
	}{{"before put", false}, {"before sequence commit", true}} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newDeviceMailboxFixture(t)
			fixture.reserve(t, fixture.envelope, nil)
			ctx := t.Context()
			// The grant writer can complete during broker I/O only if no SQLite
			// transaction remains open while calling the broker.
			broker := &publicationTestBroker{firstLookup: func(ctx context.Context) error {
				return grantTxn(ctx, fixture.db, func(tx *sql.Tx) error {
					return Revoke(ctx, tx, fixture.now, Revocation{GrantID: fixture.envelope.RecipientGrantID})
				})
			}}
			if test.staged {
				if err := broker.PutIfAbsent(ctx, deviceEnvelopeBrokerKey(fixture.scope, fixture.envelope.DeviceEnvelopeKey),
					fixture.envelope.Ciphertext, fixture.envelope.ExpiresAt); err != nil {
					t.Fatal(err)
				}
			}
			wantPuts := broker.puts
			if seq, err := PublishDeviceEnvelope(ctx, fixture.db, broker, fixture.scope, fixture.clock, fixture.envelope); seq != 0 ||
				!errors.Is(err, ErrDeviceEnvelopeUnavailable) || broker.puts != wantPuts {
				t.Fatalf("publication past grant revocation = %d, %v, puts=%d", seq, err, broker.puts)
			}
			var stored sql.NullInt64
			if err := fixture.db.QueryRowContext(ctx, `SELECT broker_sequence FROM relay_device_mailbox`).Scan(&stored); err != nil ||
				stored.Valid {
				t.Fatalf("revoked grant left broker acceptance in journal: %v, %v", stored, err)
			}
		})
	}
}

func TestDeviceEnvelopeBrokerReadRequiresCommittedSequenceAndExactBytes(t *testing.T) {
	fixture := newDeviceMailboxFixture(t)
	fixture.reserve(t, fixture.envelope, nil)
	ctx := t.Context()
	reader := &deliveryTestReader{t: t, key: deviceEnvelopeBrokerKey(fixture.scope, fixture.envelope.DeviceEnvelopeKey),
		bound: int64(len(fixture.envelope.Ciphertext)), request: FriendRequestBrokerDelivery{
			Sequence: 41, Ciphertext: fixture.envelope.Ciphertext, ExpiresAt: fixture.envelope.ExpiresAt,
		}}
	unpublished := fixture.row(t, 0)
	if result, err := ReadPublishedDeviceEnvelope(ctx, reader, fixture.scope, unpublished); result != nil ||
		!errors.Is(err, ErrDeviceEnvelopeNotPublished) || reader.calls != 0 {
		t.Fatalf("unpublished reservation reached broker: %v, calls=%d", err, reader.calls)
	}
	broker := &publicationTestBroker{}
	if sequence, err := PublishDeviceEnvelope(ctx, fixture.db, broker, fixture.scope, fixture.clock, fixture.envelope); sequence != 41 || err != nil {
		t.Fatalf("publish = %d, %v", sequence, err)
	}
	published := fixture.row(t, 41)
	overwide := published
	overwide.Sequence = uint64(math.MaxInt64) + 1
	if result, err := ReadPublishedDeviceEnvelope(ctx, reader, fixture.scope, overwide); result != nil ||
		!errors.Is(err, ErrDeviceMailboxJournal) || reader.calls != 0 {
		t.Fatalf("invalid sequence reached broker: %v, calls=%d", err, reader.calls)
	}
	result, err := ReadPublishedDeviceEnvelope(ctx, reader, fixture.scope, published)
	if err != nil || !bytes.Equal(result, fixture.envelope.Ciphertext) {
		t.Fatalf("exact broker read: %v", err)
	}
	result[0] ^= 1
	if bytes.Equal(result, reader.request.Ciphertext) {
		t.Fatal("caller can mutate broker memory")
	}
	exact := reader.request
	for _, change := range []struct {
		name string
		edit func(*FriendRequestBrokerDelivery)
	}{
		{"sequence", func(record *FriendRequestBrokerDelivery) { record.Sequence++ }},
		{"size", func(record *FriendRequestBrokerDelivery) { record.Ciphertext = record.Ciphertext[1:] }},
		{"digest", func(record *FriendRequestBrokerDelivery) { record.Ciphertext[0] ^= 1 }},
		{"expiry", func(record *FriendRequestBrokerDelivery) { record.ExpiresAt = record.ExpiresAt.Add(time.Nanosecond) }},
	} {
		t.Run(change.name, func(t *testing.T) {
			reader.request = exact
			reader.request.Ciphertext = bytes.Clone(exact.Ciphertext)
			change.edit(&reader.request)
			if result, err := ReadPublishedDeviceEnvelope(ctx, reader, fixture.scope, published); result != nil ||
				!errors.Is(err, ErrDeviceEnvelopeBrokerConflict) {
				t.Fatalf("read returned bytes or wrong error: %v", err)
			}
		})
	}
}
