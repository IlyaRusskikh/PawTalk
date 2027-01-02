package relaypolicy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestOwnDeviceInboxPurposeRevisionPartition(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.limits.MaxReservations, f.limits.MaxReservedBytes = 8, 1024
	makeEnvelope := func(id string) DeviceEnvelope {
		envelope := f.envelope
		envelope.SenderID = f.envelope.SenderID
		envelope.RecipientID = envelope.SenderID
		envelope.RecipientDeviceID = "other-own-device"
		envelope.RecipientGrantID = envelope.SenderGrantID
		envelope.EnvelopeID = OwnDeviceEnvelopePrefix + strings.Repeat(id, 64)
		return envelope
	}
	legacy, content := makeEnvelope("a"), makeEnvelope("b")
	// The wire ID is also valid in the opposite direction. Its composite
	// journal key must not make it visible to the original recipient.
	reverse := makeEnvelope("a")
	reverse.SenderDeviceID, reverse.RecipientDeviceID = legacy.RecipientDeviceID, legacy.SenderDeviceID
	f.reserve(t, legacy, nil)
	f.reserve(t, content, nil)
	f.reserve(t, reverse, nil)
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		for i, envelope := range []DeviceEnvelope{legacy, content, reverse} {
			revision := int64(7)
			if i != 0 {
				revision = OwnDeviceContentRevisionFloor + 1
			}
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO relay_device_mailbox_route_revision
				(relay_id,generation_id,sender_id,sender_device_id,envelope_id,route_revision) VALUES (?,?,?,?,?,?)`,
				f.scope.RelayID, f.scope.GenerationID, envelope.SenderID, envelope.SenderDeviceID,
				envelope.EnvelopeID, revision); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(t.Context(), `UPDATE relay_device_mailbox SET broker_sequence=1`); err != nil {
			return err
		}
		for _, caseOf := range []struct {
			name string
			read func(context.Context, *sql.Tx, FriendCodeScope, string, string, string, string, DeviceEnvelopeKey) ([]DeviceInboxCandidate, error)
			want string
		}{
			{"legacy", OwnDeviceInboxCandidates, legacy.EnvelopeID},
			{"content", OwnDeviceContentInboxCandidates, content.EnvelopeID},
		} {
			rows, err := caseOf.read(t.Context(), tx, f.scope, legacy.SenderID, legacy.RecipientDeviceID,
				legacy.RecipientGrantID, legacy.SenderDeviceID, DeviceEnvelopeKey{})
			if err != nil || len(rows) != 1 || rows[0].EnvelopeID != caseOf.want {
				t.Fatalf("%s purpose leaked a foreign candidate/cursor: %+v %v", caseOf.name, rows, err)
			}
			if next, err := caseOf.read(t.Context(), tx, f.scope, legacy.SenderID, legacy.RecipientDeviceID,
				legacy.RecipientGrantID, legacy.SenderDeviceID, rows[0].DeviceEnvelopeKey); err != nil || len(next) != 0 {
				t.Fatalf("%s cursor entered another purpose or direction: %+v %v", caseOf.name, next, err)
			}
		}
		reversed, err := OwnDeviceContentInboxCandidates(t.Context(), tx, f.scope, reverse.SenderID,
			reverse.RecipientDeviceID, reverse.RecipientGrantID, reverse.SenderDeviceID, DeviceEnvelopeKey{})
		if err != nil || len(reversed) != 1 || reversed[0].EnvelopeID != reverse.EnvelopeID {
			t.Fatalf("same logical ID in opposite direction was lost: %+v %v", reversed, err)
		}
		// ACK and release are terminal only for their exact composite key.
		for table, envelope := range map[string]DeviceEnvelope{
			"relay_device_mailbox_ack": legacy, "relay_device_mailbox_released": content,
		} {
			if _, err := tx.ExecContext(t.Context(), "INSERT INTO "+table+
				" (relay_id,generation_id,sender_id,sender_device_id,envelope_id) VALUES (?,?,?,?,?)",
				f.scope.RelayID, f.scope.GenerationID, envelope.SenderID, envelope.SenderDeviceID,
				envelope.EnvelopeID); err != nil {
				return err
			}
		}
		for _, check := range []struct {
			read func(context.Context, *sql.Tx, FriendCodeScope, string, string, string, string, DeviceEnvelopeKey) ([]DeviceInboxCandidate, error)
			want string
		}{{OwnDeviceInboxCandidates, legacy.EnvelopeID}, {OwnDeviceContentInboxCandidates, content.EnvelopeID}} {
			rows, err := check.read(t.Context(), tx, f.scope, legacy.SenderID, legacy.RecipientDeviceID,
				legacy.RecipientGrantID, legacy.SenderDeviceID, DeviceEnvelopeKey{})
			if err != nil || len(rows) != 1 || rows[0].EnvelopeID != check.want || rows[0].Pending {
				t.Fatalf("terminal journal record crossed purpose: %+v %v", rows, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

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
