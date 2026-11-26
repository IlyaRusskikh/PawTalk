package relaypolicy

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"
)

type deviceMailboxFixture struct {
	db       *sql.DB
	scope    FriendCodeScope
	now      time.Time
	envelope DeviceEnvelope
	limits   FriendRequestQueueLimits
}

func newDeviceMailboxFixture(t *testing.T) deviceMailboxFixture {
	t.Helper()
	db, now := newGrantTestDB(t), grantTime()
	sender, recipient := "sender", "recipient"
	addFriendCodeGrant(t, db, now, "sender-grant", sender)
	addFriendCodeGrant(t, db, now, "recipient-grant", recipient)
	return deviceMailboxFixture{
		db: db, scope: FriendCodeScope{RelayID: "relay-1", GenerationID: "generation-1"}, now: now,
		envelope: DeviceEnvelope{
			DeviceEnvelopeAddress: DeviceEnvelopeAddress{
				DeviceEnvelopeKey: DeviceEnvelopeKey{SenderID: sender, SenderDeviceID: "sender-device", EnvelopeID: "envelope-1"},
				RecipientID:       recipient, RecipientDeviceID: "recipient-device",
			},
			SenderGrantID: "sender-grant", RecipientGrantID: "recipient-grant", ExpiresAt: now.Add(30 * time.Minute),
			Ciphertext: []byte("synthetic mailbox body that should not appear in SQLite pages"),
		},
		limits: FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
	}
}

func (fixture deviceMailboxFixture) reserve(t *testing.T, envelope DeviceEnvelope, want error) DeviceMailboxRecord {
	t.Helper()
	var record DeviceMailboxRecord
	err := grantTxn(t.Context(), fixture.db, func(tx *sql.Tx) error {
		var err error
		record, err = ReserveDeviceEnvelope(t.Context(), tx, fixture.scope, fixture.now, fixture.limits, envelope)
		return err
	})
	if !errors.Is(err, want) || (want != nil && record != (DeviceMailboxRecord{})) {
		t.Fatalf("reserve error = %v, want %v", err, want)
	}
	return record
}

func (fixture deviceMailboxFixture) read(t *testing.T, address DeviceEnvelopeAddress, want error) DeviceMailboxRecord {
	t.Helper()
	var record DeviceMailboxRecord
	err := grantTxn(t.Context(), fixture.db, func(tx *sql.Tx) error {
		var err error
		record, err = ReadDeviceEnvelope(t.Context(), tx, fixture.scope, fixture.now, address)
		return err
	})
	if !errors.Is(err, want) || (want != nil && record != (DeviceMailboxRecord{})) {
		t.Fatalf("read error = %v, want %v", err, want)
	}
	return record
}

func (fixture deviceMailboxFixture) charges(t *testing.T, wantCount, wantBytes int64) {
	t.Helper()
	var count, size int64
	err := fixture.db.QueryRowContext(t.Context(), `
		SELECT COUNT(*), COALESCE(SUM(ciphertext_bytes), 0) FROM relay_device_mailbox
		WHERE relay_id = ? AND generation_id = ?`, fixture.scope.RelayID, fixture.scope.GenerationID).Scan(&count, &size)
	if err != nil || count != wantCount || size != wantBytes {
		t.Fatalf("mailbox charges = %d rows, %d bytes, %v; want %d rows, %d bytes", count, size, err, wantCount, wantBytes)
	}
}

func TestRelayDeviceMailboxPersistsOnlyMetadataAndReplaysExactEnvelope(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.limits.MaxReservations = 1
	got := f.reserve(t, f.envelope, nil)
	if got.DeviceEnvelopeAddress != f.envelope.DeviceEnvelopeAddress || got.SenderGrantID != f.envelope.SenderGrantID ||
		got.RecipientGrantID != f.envelope.RecipientGrantID || !got.ExpiresAt.Equal(f.envelope.ExpiresAt) ||
		got.CiphertextBytes != int64(len(f.envelope.Ciphertext)) || got.CiphertextDigest != sha256.Sum256(f.envelope.Ciphertext) || got.Sequence != 0 {
		t.Fatal("reservation metadata does not match the envelope")
	}
	var initialSequence sql.NullInt64
	if err := f.db.QueryRowContext(t.Context(), "SELECT broker_sequence FROM relay_device_mailbox").Scan(&initialSequence); err != nil || initialSequence.Valid {
		t.Fatalf("initial broker sequence = %+v, %v, want SQL NULL", initialSequence, err)
	}
	if got != f.read(t, f.envelope.DeviceEnvelopeAddress, nil) {
		t.Fatal("addressed read changed the metadata")
	}
	if _, err := f.db.ExecContext(t.Context(), "UPDATE relay_device_mailbox SET broker_sequence = 17"); err != nil {
		t.Fatal(err)
	}
	got.Sequence = 17
	f.now = f.now.Add(time.Second)
	if retry := f.reserve(t, f.envelope, nil); retry != got {
		t.Fatal("retry changed metadata or stored broker acceptance")
	}
	f.charges(t, 1, got.CiphertextBytes)

	var filename string
	if err := f.db.QueryRowContext(t.Context(), "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&filename); err != nil {
		t.Fatal(err)
	}
	pages, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(pages, got.CiphertextDigest[:]) || bytes.Contains(pages, f.envelope.Ciphertext) {
		t.Fatal("SQLite pages should contain the digest without ciphertext")
	}
}

func TestRelayDeviceMailboxConflictsOnChangedImmutableFields(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	addFriendCodeGrant(t, f.db, f.now, "other-sender-grant", f.envelope.SenderID)
	addFriendCodeGrant(t, f.db, f.now, "other-recipient-grant", f.envelope.RecipientID)
	addFriendCodeGrant(t, f.db, f.now, "foreign-profile-grant", "foreign-profile")
	original := f.reserve(t, f.envelope, nil)
	for _, tc := range []struct {
		name   string
		change func(*DeviceEnvelope)
	}{
		{"recipient profile", func(envelope *DeviceEnvelope) {
			envelope.RecipientID, envelope.RecipientGrantID = "foreign-profile", "foreign-profile-grant"
		}},
		{"recipient device", func(envelope *DeviceEnvelope) { envelope.RecipientDeviceID = "other-device" }},
		{"sender grant", func(envelope *DeviceEnvelope) { envelope.SenderGrantID = "other-sender-grant" }},
		{"recipient grant", func(envelope *DeviceEnvelope) { envelope.RecipientGrantID = "other-recipient-grant" }},
		{"expiry", func(envelope *DeviceEnvelope) { envelope.ExpiresAt = envelope.ExpiresAt.Add(time.Millisecond) }},
		{"body", func(envelope *DeviceEnvelope) {
			envelope.Ciphertext = bytes.Clone(envelope.Ciphertext)
			envelope.Ciphertext[0] ^= 1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := f.envelope
			tc.change(&changed)
			f.reserve(t, changed, ErrDeviceEnvelopeConflict)
			if f.read(t, f.envelope.DeviceEnvelopeAddress, nil) != original {
				t.Fatal("conflict modified the original reservation")
			}
		})
	}
	f.charges(t, 1, original.CiphertextBytes)
}

func TestRelayDeviceMailboxMasksForeignAddressAndGeneration(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.reserve(t, f.envelope, nil)
	for _, change := range []func(*DeviceEnvelopeAddress){
		func(address *DeviceEnvelopeAddress) { address.RecipientID = "other-profile" },
		func(address *DeviceEnvelopeAddress) { address.RecipientDeviceID = "other-device" },
		func(address *DeviceEnvelopeAddress) { address.SenderID = "other-profile" },
		func(address *DeviceEnvelopeAddress) { address.SenderDeviceID = "other-device" },
		func(address *DeviceEnvelopeAddress) { address.EnvelopeID = "other-envelope" },
	} {
		address := f.envelope.DeviceEnvelopeAddress
		change(&address)
		f.read(t, address, ErrDeviceEnvelopeUnavailable)
	}
	other := f
	other.scope.GenerationID = "generation-2"
	other.read(t, other.envelope.DeviceEnvelopeAddress, ErrDeviceEnvelopeUnavailable)
	other.reserve(t, other.envelope, nil)
	other.charges(t, 1, int64(len(other.envelope.Ciphertext)))
	f.charges(t, 1, int64(len(f.envelope.Ciphertext)))

	sameSenderOtherDevice := f.envelope
	sameSenderOtherDevice.SenderDeviceID = "next-sender-device"
	f.reserve(t, sameSenderOtherDevice, nil)
	f.charges(t, 2, 2*int64(len(f.envelope.Ciphertext)))
}

func TestRelayDeviceMailboxRequiresBothLiveExactGrantsAndDeadline(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	for _, change := range []func(*DeviceEnvelope){
		func(envelope *DeviceEnvelope) { envelope.SenderGrantID = envelope.RecipientGrantID },
		func(envelope *DeviceEnvelope) { envelope.RecipientGrantID = envelope.SenderGrantID },
		func(envelope *DeviceEnvelope) { envelope.ExpiresAt = f.now },
		func(envelope *DeviceEnvelope) { envelope.ExpiresAt = f.now.Add(time.Hour + time.Millisecond) },
	} {
		envelope := f.envelope
		change(&envelope)
		f.reserve(t, envelope, ErrDeviceEnvelopeUnavailable)
	}
	f.charges(t, 0, 0)
	f.reserve(t, f.envelope, nil)
	expired := f
	expired.now = f.envelope.ExpiresAt
	expired.read(t, expired.envelope.DeviceEnvelopeAddress, ErrDeviceEnvelopeUnavailable)
	expired.reserve(t, expired.envelope, ErrDeviceEnvelopeUnavailable)

	for _, revokeSender := range []bool{true, false} {
		f := newDeviceMailboxFixture(t)
		f.reserve(t, f.envelope, nil)
		profile, grant := f.envelope.RecipientID, f.envelope.RecipientGrantID
		if revokeSender {
			profile, grant = f.envelope.SenderID, f.envelope.SenderGrantID
		}
		addFriendCodeGrant(t, f.db, f.now, "independent-valid-grant", profile)
		if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			return Revoke(t.Context(), tx, f.now, Revocation{GrantID: grant})
		}); err != nil {
			t.Fatal(err)
		}
		f.read(t, f.envelope.DeviceEnvelopeAddress, ErrDeviceEnvelopeUnavailable)
		f.reserve(t, f.envelope, ErrDeviceEnvelopeUnavailable)
		f.charges(t, 1, int64(len(f.envelope.Ciphertext)))
	}
}

func TestRelayDeviceMailboxQuotaSerializesAndRetainsExpiredReservation(t *testing.T) {
	for _, countLimit := range []bool{true, false} {
		f := newDeviceMailboxFixture(t)
		size := int64(len(f.envelope.Ciphertext))
		if countLimit {
			f.limits.MaxReservations = 1
		} else {
			f.limits.MaxReservedBytes = size
		}
		ctx := t.Context()
		start, result := make(chan struct{}), make(chan error, 2)
		for _, id := range []string{"first", "second"} {
			envelope := f.envelope
			envelope.EnvelopeID = id
			go func() {
				<-start
				result <- grantTxn(ctx, f.db, func(tx *sql.Tx) error {
					_, err := ReserveDeviceEnvelope(ctx, tx, f.scope, f.now, f.limits, envelope)
					return err
				})
			}()
		}
		close(start)
		var success, full int
		for range 2 {
			switch err := <-result; {
			case err == nil:
				success++
			case errors.Is(err, ErrDeviceMailboxFull):
				full++
			default:
				t.Fatalf("concurrent reservation returned %v", err)
			}
		}
		if success != 1 || full != 1 {
			t.Fatalf("quota race allowed %d reserves and %d rejects", success, full)
		}
		f.charges(t, 1, size)
		f.now = f.envelope.ExpiresAt
		next := f.envelope
		next.ExpiresAt = f.now.Add(time.Minute)
		f.reserve(t, next, ErrDeviceMailboxFull)
		f.charges(t, 1, size)
	}
}

func TestRelayDeviceMailboxRollbackAndEnvelopeBound(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	ctx := t.Context()
	rollback := errors.New("fixture abort after insert")
	err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		if _, err := ReserveDeviceEnvelope(ctx, tx, f.scope, f.now, f.limits, f.envelope); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("rollback did not follow a successful reservation: %v", err)
	}
	f.read(t, f.envelope.DeviceEnvelopeAddress, ErrDeviceEnvelopeUnavailable)
	f.charges(t, 0, 0)

	oversized := f.envelope
	oversized.Ciphertext = make([]byte, f.limits.MaxEnvelopeBytes+1)
	f.reserve(t, oversized, ErrDeviceMailboxFull)
	f.charges(t, 0, 0)
	f.reserve(t, f.envelope, nil)
	f.charges(t, 1, int64(len(f.envelope.Ciphertext)))
}
