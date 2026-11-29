package relaypolicy

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAttachmentUploadProgressCommitsExactPrefixAcrossReopen(t *testing.T) {
	ctx, now := t.Context(), grantTime()
	path := filepath.Join(t.TempDir(), "attachment-upload.sqlite")
	db := openGrantTestDB(t, path)
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error { return EnsureSchema(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	scope := FriendCodeScope{RelayID: "relay", GenerationID: "generation"}
	addFriendCodeGrant(t, db, now, "upload-sender", "sender")
	addFriendCodeGrant(t, db, now, "upload-recipient", "recipient")
	if _, err := db.ExecContext(ctx, "INSERT INTO main.relay_server_authority VALUES (1, ?, ?, 1, 'fixture', 'fixture')",
		scope.RelayID, scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	const size int64 = 8
	request := AttachmentRequest{
		Address: DeviceEnvelopeAddress{
			DeviceEnvelopeKey: DeviceEnvelopeKey{SenderID: "sender", SenderDeviceID: "sender-device", EnvelopeID: "message"},
			RecipientID:       "recipient", RecipientDeviceID: "recipient-device",
		},
		SenderGrantID: "upload-sender", RecipientGrantID: "upload-recipient", RouteRevision: 1,
		ExpiresAt: now.Add(30 * time.Minute), CiphertextBytes: size,
		CiphertextDigest: sha256.Sum256([]byte("file-box")),
	}
	limits := AttachmentLimits{MaxAttachmentBytes: 16, MaxReservedBytes: 32, MaxReservations: 4, MaxRetainedReservations: 8,
		MaxSenderReservedBytes: 32, MaxSenderReservations: 4, MaxSenderRetained: 8, MaxTTL: time.Hour}
	reserve := func(mark byte) AttachmentReservation {
		t.Helper()
		input := request
		id := [32]byte{mark}
		input.RequestID = id
		var row AttachmentReservation
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			var err error
			row, err = ReserveAttachment(ctx, tx, scope, now, limits, id, input)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	expectOffset := func(record AttachmentReservation, at time.Time, want int64, expected error) {
		t.Helper()
		var offset int64
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			var err error
			offset, err = AttachmentUploadOffset(ctx, tx, at, record)
			return err
		})
		if !errors.Is(err, expected) || offset != want {
			t.Fatalf("upload offset = %d, %v, want %d, %v", offset, err, want, expected)
		}
	}
	advance := func(record AttachmentReservation, from, to int64, expected error) {
		t.Helper()
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			return AdvanceAttachmentUpload(ctx, tx, now, record, from, to)
		})
		if !errors.Is(err, expected) {
			t.Fatalf("advance %d to %d = %v, want %v", from, to, err, expected)
		}
	}
	publish := func(record AttachmentReservation) {
		t.Helper()
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			_, err := PublishAttachment(ctx, tx, now, record)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	resumable, whole := reserve(1), reserve(2)
	if _, err := db.ExecContext(ctx, "DROP TABLE main."+AttachmentUploadTable); err != nil {
		t.Fatal(err)
	}
	expectOffset(resumable, now, 0, nil)
	publish(whole)
	expectOffset(whole, now, size, nil)
	advance(whole, 0, 1, ErrAttachmentUnavailable)
	advance(resumable, -1, 2, ErrAttachmentUnavailable)
	advance(resumable, 0, size+1, ErrAttachmentUnavailable)
	advance(resumable, 1, 2, ErrAttachmentConflict)
	var present bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name = ?)",
		AttachmentUploadTable).Scan(&present); err != nil || present {
		t.Fatalf("reads or rejected writes installed the optional table: %t, %v", present, err)
	}
	advance(resumable, 0, 2, nil)
	expectOffset(resumable, now, 2, nil)
	expectOffset(whole, now, size, nil)

	interrupted := errors.New("synthetic failure before the writer commits")
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		if err := AdvanceAttachmentUpload(ctx, tx, now, resumable, 2, 5); err != nil {
			return err
		}
		return interrupted
	}); !errors.Is(err, interrupted) {
		t.Fatalf("failed writer: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openGrantTestDB(t, path)
	expectOffset(resumable, now, 2, nil)
	advance(resumable, 0, 2, ErrAttachmentConflict)
	advance(resumable, 2, 2, ErrAttachmentUnavailable)
	advance(resumable, 5, size, ErrAttachmentConflict)

	foreign := resumable
	foreign.Scope.GenerationID = "different-generation"
	expectOffset(foreign, now, 0, ErrAttachmentUnavailable)
	advance(foreign, 2, size, ErrAttachmentUnavailable)
	wrong := resumable
	wrong.Request.Address.RecipientDeviceID = "different-device"
	expectOffset(wrong, now, 0, ErrAttachmentConflict)
	advance(wrong, 2, size, ErrAttachmentConflict)
	expectOffset(resumable, request.ExpiresAt, 0, ErrAttachmentUnavailable)

	advance(resumable, 2, size, nil)
	expectOffset(resumable, now, size, nil)
	publish(resumable)
	expectOffset(resumable, now, size, nil)
	if _, err := db.ExecContext(ctx, "UPDATE main."+AttachmentUploadTable+" SET committed_bytes = ? WHERE object_id = ?",
		size-1, resumable.ID[:]); err != nil {
		t.Fatal(err)
	}
	expectOffset(resumable, now, 0, ErrAttachmentJournal)
	other := reserve(3)
	revokeTestGrant(t, db, now, Revocation{GrantID: request.RecipientGrantID}, nil)
	expectOffset(resumable, now, 0, ErrAttachmentUnavailable)
	advance(other, 0, 2, ErrAttachmentUnavailable)
}
