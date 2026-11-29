package relaypolicy

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestDeviceAttachmentManifestBindsExactPublishedReferences(t *testing.T) {
	ctx := t.Context()
	fixture := newDeviceMailboxFixture(t)
	fixture.limits.MaxReservations = 4
	if _, err := fixture.db.ExecContext(ctx, "INSERT INTO main.relay_server_authority VALUES (1, ?, ?, 1, 'fixture', 'fixture')",
		fixture.scope.RelayID, fixture.scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	addFriendCodeGrant(t, fixture.db, fixture.now, "other-recipient-grant", fixture.envelope.RecipientID)
	const revision int64 = 1
	limits := AttachmentLimits{
		MaxAttachmentBytes: 64, MaxReservedBytes: 256, MaxReservations: 16, MaxRetainedReservations: 20,
		MaxSenderReservedBytes: 256, MaxSenderReservations: 16, MaxSenderRetained: 20, MaxTTL: time.Hour,
	}
	request := AttachmentRequest{
		Address: fixture.envelope.DeviceEnvelopeAddress, SenderGrantID: fixture.envelope.SenderGrantID,
		RecipientGrantID: fixture.envelope.RecipientGrantID, RouteRevision: revision,
		ExpiresAt: fixture.envelope.ExpiresAt.Add(time.Minute), CiphertextBytes: 8,
		CiphertextDigest: sha256.Sum256([]byte("opaque-box")),
	}
	save := func(n byte, input AttachmentRequest, publish bool) [32]byte {
		t.Helper()
		id := [32]byte{n}
		input.RequestID = id
		if err := grantTxn(ctx, fixture.db, func(tx *sql.Tx) error {
			record, err := ReserveAttachment(ctx, tx, fixture.scope, fixture.now, limits, id, input)
			if err != nil || !publish {
				return err
			}
			_, err = PublishAttachment(ctx, tx, fixture.now, record)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	bind := func(envelope DeviceEnvelope, fresh bool, ids [][32]byte, want error) DeviceMailboxRecord {
		t.Helper()
		var result DeviceMailboxRecord
		err := grantTxn(ctx, fixture.db, func(tx *sql.Tx) error {
			record, err := ReserveDeviceEnvelope(ctx, tx, fixture.scope, fixture.now, fixture.limits, envelope)
			if err != nil {
				return err
			}
			result = record
			return BindDeviceAttachments(ctx, tx, fixture.scope, fixture.now, record, revision, fresh, ids)
		})
		if !errors.Is(err, want) {
			t.Fatalf("bind fresh=%t %v returned %v, want %v", fresh, ids, err, want)
		}
		return result
	}

	first, second, unreferenced := save(1, request, true), save(2, request, true), save(3, request, true)
	pending := save(4, request, false)
	if _, err := fixture.db.ExecContext(ctx, "DROP TABLE main."+DeviceAttachmentTable); err != nil {
		t.Fatal(err)
	}
	plain := fixture.envelope
	plain.EnvelopeID = "plaintext-legacy"
	bind(plain, true, nil, nil)
	bind(plain, false, nil, nil)
	bind(plain, false, [][32]byte{first}, ErrAttachmentConflict)
	bind(fixture.envelope, true, [][32]byte{pending}, ErrAttachmentUnavailable)
	fixture.read(t, fixture.envelope.DeviceEnvelopeAddress, ErrDeviceEnvelopeUnavailable)
	for index, change := range []func(*AttachmentRequest){
		func(value *AttachmentRequest) { value.Address.EnvelopeID = plain.EnvelopeID },
		func(value *AttachmentRequest) { value.Address.RecipientDeviceID = "other-device" },
		func(value *AttachmentRequest) { value.RecipientGrantID = "other-recipient-grant" },
		func(value *AttachmentRequest) { value.RouteRevision++ },
		func(value *AttachmentRequest) { value.ExpiresAt = fixture.envelope.ExpiresAt.Add(-time.Second) },
	} {
		object := request
		change(&object)
		bad := save(byte(10+index), object, true)
		bind(fixture.envelope, true, [][32]byte{bad}, ErrAttachmentUnavailable)
	}
	for _, ids := range [][][32]byte{{first, first}, {{}}, make([][32]byte, MaxDeviceAttachments+1)} {
		bind(fixture.envelope, true, ids, ErrAttachmentUnavailable)
	}
	manifest := [][32]byte{first, second}
	record := bind(fixture.envelope, true, manifest, nil)
	bind(fixture.envelope, false, manifest, nil)
	for _, change := range [][][32]byte{nil, {second, first}, {first}, {first, second, unreferenced}} {
		bind(fixture.envelope, false, change, ErrAttachmentConflict)
	}
	read := func(envelope DeviceMailboxRecord, scope FriendCodeScope, route int64, id [32]byte,
		at time.Time, want error) AttachmentReservation {
		t.Helper()
		var result AttachmentReservation
		err := grantTxn(ctx, fixture.db, func(tx *sql.Tx) error {
			var err error
			result, err = ReadDeviceAttachment(ctx, tx, scope, at, envelope, route, id)
			return err
		})
		if !errors.Is(err, want) || (want != nil && result != (AttachmentReservation{})) {
			t.Fatalf("read attachment %v returned %+v and %v, want %v", id, result, err, want)
		}
		return result
	}
	read(record, fixture.scope, revision, first, fixture.now, ErrAttachmentUnavailable)
	if _, err := fixture.db.ExecContext(ctx, "UPDATE main.relay_device_mailbox SET broker_sequence = 17 WHERE envelope_id = ?", record.EnvelopeID); err != nil {
		t.Fatal(err)
	}
	record = fixture.read(t, fixture.envelope.DeviceEnvelopeAddress, nil)
	if err := grantTxn(ctx, fixture.db, func(tx *sql.Tx) error {
		return AcknowledgeDeviceEnvelope(ctx, tx, fixture.scope, record, record.CiphertextDigest)
	}); err != nil {
		t.Fatal(err)
	}
	if got := bind(fixture.envelope, false, manifest, nil); got.Sequence != record.Sequence {
		t.Fatalf("retry lost original broker sequence: %+v", got)
	}
	if got := read(record, fixture.scope, revision, first, fixture.now, nil); got.ID != first || got.State != AttachmentPublished {
		t.Fatalf("wrong manifest object: %+v", got)
	}
	read(record, fixture.scope, revision, unreferenced, fixture.now, ErrAttachmentUnavailable)
	read(record, fixture.scope, revision+1, first, fixture.now, ErrAttachmentUnavailable)
	read(record, fixture.scope, revision, first, record.ExpiresAt, ErrAttachmentUnavailable)
	wrong := record
	wrong.RecipientDeviceID = "wrong-device"
	read(wrong, fixture.scope, revision, first, fixture.now, ErrAttachmentUnavailable)
	wrong = record
	wrong.RecipientGrantID = "other-recipient-grant"
	read(wrong, fixture.scope, revision, first, fixture.now, ErrAttachmentUnavailable)
	foreign := fixture.scope
	foreign.GenerationID = "another-generation"
	read(record, foreign, revision, first, fixture.now, ErrAttachmentUnavailable)

	// A corrupted manifest must fail closed rather than authorizing its first ID.
	duplicate := append(first[:], first[:]...)
	if _, err := fixture.db.ExecContext(ctx, "UPDATE main.relay_device_mailbox_attachments SET object_ids = ?", duplicate); err != nil {
		t.Fatal(err)
	}
	read(record, fixture.scope, revision, first, fixture.now, ErrAttachmentJournal)
}
