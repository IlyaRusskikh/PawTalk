package relaypolicy

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
)

func TestDeviceInboxCandidatePartitionAndBound(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.limits.MaxReservations = 64
	f.limits.MaxReservedBytes = 8192
	for i := 0; i <= DeviceInboxPageLimit; i++ {
		envelope := f.envelope
		envelope.EnvelopeID = fmt.Sprintf("envelope-%02d", i)
		f.reserve(t, envelope, nil)
	}
	sibling := f.envelope
	sibling.EnvelopeID = "envelope-sibling"
	sibling.RecipientDeviceID = "sibling-device"
	f.reserve(t, sibling, nil)

	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `
			UPDATE relay_device_mailbox SET broker_sequence = 1
			WHERE envelope_id IN ('envelope-00', 'envelope-01', 'envelope-16');
			INSERT INTO relay_device_mailbox_ack
			SELECT relay_id, generation_id, sender_id, sender_device_id, envelope_id
			FROM relay_device_mailbox WHERE envelope_id = 'envelope-01';`); err != nil {
			return err
		}
		read := func(scope FriendCodeScope, deviceID, grantID string, after DeviceEnvelopeKey) []DeviceInboxCandidate {
			t.Helper()
			rows, err := DeviceInboxCandidates(t.Context(), tx, scope, f.envelope.RecipientID, deviceID, grantID, after)
			if err != nil {
				t.Fatal(err)
			}
			return rows
		}
		first := read(f.scope, f.envelope.RecipientDeviceID, f.envelope.RecipientGrantID, DeviceEnvelopeKey{})
		if len(first) != DeviceInboxPageLimit || !first[0].Pending || first[1].Pending || first[2].Pending {
			t.Fatalf("first page count/visibility = %d, %v", len(first), first)
		}
		next := read(f.scope, f.envelope.RecipientDeviceID, f.envelope.RecipientGrantID, first[len(first)-1].DeviceEnvelopeKey)
		if len(next) != 1 || next[0].EnvelopeID != "envelope-16" || !next[0].Pending {
			t.Fatalf("second page = %v", next)
		}
		if siblingPage := read(f.scope, sibling.RecipientDeviceID, f.envelope.RecipientGrantID, DeviceEnvelopeKey{}); len(siblingPage) != 1 || siblingPage[0].EnvelopeID != sibling.EnvelopeID {
			t.Fatalf("sibling page = %v", siblingPage)
		}
		if foreign := read(f.scope, f.envelope.RecipientDeviceID, f.envelope.SenderGrantID, DeviceEnvelopeKey{}); len(foreign) != 0 {
			t.Fatalf("foreign grant page = %v", foreign)
		}
		if old := read(FriendCodeScope{RelayID: f.scope.RelayID, GenerationID: "old"}, f.envelope.RecipientDeviceID, f.envelope.RecipientGrantID, DeviceEnvelopeKey{}); len(old) != 0 {
			t.Fatalf("foreign generation page = %v", old)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceInboxRequiresPreparedIndex(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), "DROP INDEX relay_device_mailbox_inbox"); err != nil {
			return err
		}
		_, err := DeviceInboxCandidates(t.Context(), tx, f.scope,
			f.envelope.RecipientID, f.envelope.RecipientDeviceID, f.envelope.RecipientGrantID, DeviceEnvelopeKey{})
		if err == nil {
			t.Fatal("discovery silently scanned a database without the inbox index")
		}
		var index string
		err = tx.QueryRowContext(t.Context(),
			"SELECT name FROM sqlite_schema WHERE name = 'relay_device_mailbox_inbox'").Scan(&index)
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("discovery added a missing index: %v", err)
		}
		return EnsureSchema(t.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
}
