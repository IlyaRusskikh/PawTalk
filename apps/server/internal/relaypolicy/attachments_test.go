package relaypolicy

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAttachmentLedgerReservationAndCleanupAcrossReopen(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "attachment-ledger.sqlite")
	db := openGrantTestDB(t, path)
	if err := grantTxn(ctx, db, func(tx *sql.Tx) error { return EnsureSchema(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	scope := FriendCodeScope{RelayID: "relay", GenerationID: "generation"}
	now := grantTime()
	addFriendCodeGrant(t, db, now, "sender-grant", "sender")
	addFriendCodeGrant(t, db, now, "recipient-grant", "recipient")
	if _, err := db.ExecContext(ctx, "INSERT INTO main.relay_server_authority VALUES (1, ?, ?, 1, 'fixture', 'fixture')",
		scope.RelayID, scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	limits := AttachmentLimits{MaxAttachmentBytes: 12, MaxReservedBytes: 12, MaxReservations: 2,
		MaxRetainedReservations: 3, MaxSenderReservedBytes: 12, MaxSenderReservations: 2, MaxSenderRetained: 3,
		MaxTTL: 45 * time.Minute}
	request := AttachmentRequest{
		RequestID: [32]byte{1},
		Address: DeviceEnvelopeAddress{
			DeviceEnvelopeKey: DeviceEnvelopeKey{SenderID: "sender", SenderDeviceID: "sender-device", EnvelopeID: "message"},
			RecipientID:       "recipient", RecipientDeviceID: "recipient-device",
		},
		SenderGrantID: "sender-grant", RecipientGrantID: "recipient-grant",
		RouteRevision: 3, ExpiresAt: now.Add(30 * time.Minute), CiphertextBytes: 7,
		CiphertextDigest: sha256.Sum256([]byte{0x06, 0x91, 0xef, 0x8a, 0x43, 0x01, 0xee}),
	}
	execute := func(want error, effect func(*sql.Tx) (AttachmentReservation, error)) AttachmentReservation {
		t.Helper()
		var row AttachmentReservation
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			var err error
			row, err = effect(tx)
			return err
		})
		if !errors.Is(err, want) || (want != nil && row != (AttachmentReservation{})) {
			t.Fatalf("ledger effect was state %d, error %v, want %v", row.State, err, want)
		}
		return row
	}
	reserve := func(want error, id byte, request AttachmentRequest) AttachmentReservation {
		t.Helper()
		return execute(want, func(tx *sql.Tx) (AttachmentReservation, error) {
			return ReserveAttachment(ctx, tx, scope, now, limits, [32]byte{id}, request)
		})
	}
	first := reserve(nil, 1, request)
	if first.State != AttachmentReserved || reserve(nil, 2, request) != first {
		t.Fatal("exact retry did not return the reserved object")
	}
	for _, change := range []func(*AttachmentRequest){
		func(value *AttachmentRequest) { value.Address.RecipientDeviceID = "other-device" },
		func(value *AttachmentRequest) { value.Address.EnvelopeID = "other-message" },
		func(value *AttachmentRequest) { value.RouteRevision++ },
		func(value *AttachmentRequest) { value.RecipientGrantID = "other-grant" },
		func(value *AttachmentRequest) { value.CiphertextBytes++ },
		func(value *AttachmentRequest) { value.CiphertextDigest[0]++ },
		func(value *AttachmentRequest) { value.ExpiresAt = value.ExpiresAt.Add(time.Second) },
	} {
		changed := request
		change(&changed)
		reserve(ErrAttachmentConflict, 3, changed)
	}
	second := request
	second.RequestID[0] = 2
	reserve(ErrAttachmentConflict, 1, second)
	reserve(ErrAttachmentFull, 2, second)
	second.CiphertextBytes = 5
	tooLong := second
	tooLong.ExpiresAt = now.Add(limits.MaxTTL + time.Second)
	reserve(ErrAttachmentUnavailable, 2, tooLong)
	secondRecord := reserve(nil, 2, second)
	third := second
	third.RequestID[0] = 3
	reserve(ErrAttachmentFull, 3, third)
	publish := func(at time.Time, row AttachmentReservation, want error) AttachmentReservation {
		t.Helper()
		return execute(want, func(tx *sql.Tx) (AttachmentReservation, error) {
			return PublishAttachment(ctx, tx, at, row)
		})
	}
	forged := first
	forged.Request.RouteRevision++
	publish(now, forged, ErrAttachmentConflict)
	published := publish(now, first, nil)
	if published.State != AttachmentPublished || publish(now, first, nil) != published {
		t.Fatal("publication retry was not idempotent")
	}
	complete := func(row AttachmentReservation, want error) AttachmentReservation {
		t.Helper()
		return execute(want, func(tx *sql.Tx) (AttachmentReservation, error) {
			return CompleteAttachmentCleanup(ctx, tx, row)
		})
	}
	complete(published, ErrAttachmentUnavailable)
	revokeTestGrant(t, db, now, Revocation{GrantID: request.RecipientGrantID}, nil)
	publish(now, published, ErrAttachmentUnavailable)
	publish(now, secondRecord, ErrAttachmentUnavailable)
	deleting := execute(nil, func(tx *sql.Tx) (AttachmentReservation, error) {
		return BeginAttachmentCleanup(ctx, tx, first)
	})
	if deleting.State != AttachmentDeleting {
		t.Fatal("cleanup did not fence a published object")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openGrantTestDB(t, path)
	if loaded := execute(nil, func(tx *sql.Tx) (AttachmentReservation, error) {
		return LoadAttachment(ctx, tx, scope, first.ID)
	}); loaded != deleting {
		t.Fatal("interrupted cleanup did not survive reopen")
	}
	publish(now, first, ErrAttachmentUnavailable)
	addFriendCodeGrant(t, db, now, "replacement-grant", "recipient")
	third.RecipientGrantID = "replacement-grant"
	reserve(ErrAttachmentFull, 3, third)
	released := complete(deleting, nil)
	if released.State != AttachmentReleased || complete(deleting, nil) != released || reserve(nil, 9, request) != released {
		t.Fatal("confirmed cleanup did not retain the exact replay marker")
	}
	thirdRecord := reserve(nil, 3, third)
	thirdDeleting := execute(nil, func(tx *sql.Tx) (AttachmentReservation, error) {
		return BeginAttachmentCleanup(ctx, tx, thirdRecord)
	})
	complete(thirdDeleting, nil)
	fourth := third
	fourth.RequestID[0] = 4
	reserve(ErrAttachmentFull, 4, fourth)
	foreign := scope
	foreign.GenerationID = "replacement"
	if _, err := db.ExecContext(ctx, "UPDATE main.relay_server_authority SET generation_id = ?", foreign.GenerationID); err != nil {
		t.Fatal(err)
	}
	complete(deleting, ErrAttachmentUnavailable)
	execute(ErrAttachmentUnavailable, func(tx *sql.Tx) (AttachmentReservation, error) {
		return LoadAttachment(ctx, tx, foreign, first.ID)
	})
}

func TestAttachmentLedgerConcurrentWritersShareCapacity(t *testing.T) {
	ctx := t.Context()
	db, now := newGrantTestDB(t), grantTime()
	scope := FriendCodeScope{RelayID: "relay", GenerationID: "generation"}
	addFriendCodeGrant(t, db, now, "sender-grant", "sender")
	addFriendCodeGrant(t, db, now, "recipient-grant", "recipient")
	if _, err := db.ExecContext(ctx, "INSERT INTO main.relay_server_authority VALUES (1, ?, ?, 1, 'fixture', 'fixture')",
		scope.RelayID, scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	limits := AttachmentLimits{MaxAttachmentBytes: 7, MaxReservedBytes: 7, MaxReservations: 1,
		MaxRetainedReservations: 8, MaxSenderReservedBytes: 7, MaxSenderReservations: 1, MaxSenderRetained: 8, MaxTTL: time.Hour}
	results := make(chan error, 8)
	for attempt := byte(1); attempt <= 8; attempt++ {
		go func() {
			results <- grantTxn(ctx, db, func(tx *sql.Tx) error {
				_, err := ReserveAttachment(ctx, tx, scope, now, limits, [32]byte{attempt}, AttachmentRequest{
					RequestID: [32]byte{attempt},
					Address: DeviceEnvelopeAddress{
						DeviceEnvelopeKey: DeviceEnvelopeKey{SenderID: "sender", SenderDeviceID: "sender-device", EnvelopeID: "message"},
						RecipientID:       "recipient", RecipientDeviceID: "recipient-device",
					},
					SenderGrantID: "sender-grant", RecipientGrantID: "recipient-grant", RouteRevision: 1,
					ExpiresAt: now.Add(time.Minute), CiphertextBytes: 7,
				})
				return err
			})
		}()
	}
	var admitted int
	for range 8 {
		if err := <-results; err == nil {
			admitted++
		} else if !errors.Is(err, ErrAttachmentFull) {
			t.Errorf("concurrent reserve: %v", err)
		}
	}
	if admitted != 1 {
		t.Fatalf("concurrent reserves admitted %d, want 1", admitted)
	}
}

func TestAttachmentLedgerFencesProfileCapacityAndPagesExpiry(t *testing.T) {
	ctx := t.Context()
	db, now := newGrantTestDB(t), grantTime()
	scope := FriendCodeScope{RelayID: "relay", GenerationID: "generation"}
	for _, profile := range []string{"first", "second", "recipient"} {
		addFriendCodeGrant(t, db, now, profile+"-grant", profile)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO main.relay_server_authority VALUES (1, ?, ?, 1, 'fixture', 'fixture')",
		scope.RelayID, scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	limits := AttachmentLimits{MaxAttachmentBytes: 5, MaxReservedBytes: 10, MaxReservations: 5, MaxRetainedReservations: 9,
		MaxSenderReservedBytes: 5, MaxSenderReservations: 2, MaxSenderRetained: 2, MaxTTL: time.Minute}
	at := now.Add(30 * time.Second)
	reserve := func(profile, device string, id byte, size int64, expires time.Time, want error) AttachmentReservation {
		t.Helper()
		var record AttachmentReservation
		err := grantTxn(ctx, db, func(tx *sql.Tx) error {
			var err error
			record, err = ReserveAttachment(ctx, tx, scope, now, limits, [32]byte{id}, AttachmentRequest{
				RequestID: [32]byte{id},
				Address: DeviceEnvelopeAddress{
					DeviceEnvelopeKey: DeviceEnvelopeKey{SenderID: profile, SenderDeviceID: device, EnvelopeID: "envelope"},
					RecipientID:       "recipient", RecipientDeviceID: "recipient-device",
				},
				SenderGrantID: profile + "-grant", RecipientGrantID: "recipient-grant", RouteRevision: 1,
				ExpiresAt: expires, CiphertextBytes: size,
			})
			return err
		})
		if !errors.Is(err, want) {
			t.Fatalf("reserve %d for %s: got %v, want %v", id, profile, err, want)
		}
		return record
	}
	first := reserve("first", "device-a", 1, 3, at, nil)
	reserve("first", "device-b", 2, 3, at, ErrAttachmentFull)
	sibling := reserve("first", "device-b", 3, 1, at, nil)
	reserve("first", "device-c", 4, 1, at, ErrAttachmentFull)
	other := reserve("second", "device-a", 5, 2, at, nil)
	reserve("second", "device-b", 6, 1, at.Add(time.Second), nil)

	var initial, rest []AttachmentCleanupCursor
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		// A pending removal remains eligible and charged after a restart.
		if _, err := BeginAttachmentCleanup(ctx, tx, first); err != nil {
			return err
		}
		var err error
		initial, err = ExpiredAttachments(ctx, tx, scope, at, AttachmentCleanupCursor{}, 2)
		if err != nil {
			return err
		}
		if len(initial) != 2 || initial[0].ID != first.ID || initial[1].ID != sibling.ID {
			t.Fatalf("expired first page: %+v", initial)
		}
		rest, err = ExpiredAttachments(ctx, tx, scope, at, initial[1], 2)
		return err
	})
	if err != nil || len(rest) != 1 || rest[0].ID != other.ID {
		t.Fatalf("expired next page: %+v, %v", rest, err)
	}
	err = grantTxn(ctx, db, func(tx *sql.Tx) error {
		if _, err := CompleteAttachmentCleanup(ctx, tx, first); err != nil {
			return err
		}
		if _, err := BeginAttachmentCleanup(ctx, tx, sibling); err != nil {
			return err
		}
		_, err := CompleteAttachmentCleanup(ctx, tx, sibling)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	reserve("first", "device-c", 7, 1, at, ErrAttachmentFull)
	if replay := reserve("first", "device-a", 1, 3, at, nil); replay.State != AttachmentReleased || replay.ID != first.ID {
		t.Fatalf("retained replay marker changed: %+v", replay)
	}
}
