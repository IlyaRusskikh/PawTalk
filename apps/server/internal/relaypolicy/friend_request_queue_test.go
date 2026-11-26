package relaypolicy

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func testFriendRequestEnvelope(now time.Time) FriendRequestEnvelope {
	use := testFriendCodeUse(now)
	return FriendRequestEnvelope{
		RequesterID: use.RequesterID, RecipientID: use.RecipientID, RequestID: use.RequestID,
		QueueExpiresAt: use.QueueExpiresAt, Ciphertext: []byte("synthetic ciphertext marker for SQLite queue reservation"),
	}
}

func reserveTestFriendRequest(t *testing.T, db *sql.DB, scope FriendCodeScope, now time.Time,
	bearer string, limits FriendRequestQueueLimits, envelope FriendRequestEnvelope, want error,
) FriendRequestAdmission {
	t.Helper()
	ctx := t.Context()
	var admission FriendRequestAdmission
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		var err error
		admission, err = ReserveFriendRequest(ctx, tx, scope, now, bearer, limits, envelope)
		return err
	})
	if !errors.Is(err, want) || (want != nil && admission != (FriendRequestAdmission{})) {
		t.Fatalf("reservation = %+v, %v, want %v", admission, err, want)
	}
	return admission
}

func expectFriendRequestCharges(t *testing.T, db *sql.DB, wantUses, wantRows, wantBytes int64) {
	t.Helper()
	var uses, rows, reservedBytes int64
	err := db.QueryRowContext(t.Context(), `
		SELECT (SELECT COUNT(*) FROM relay_friend_code_uses), COUNT(*), COALESCE(SUM(ciphertext_bytes), 0)
		FROM relay_friend_request_reservations`).Scan(&uses, &rows, &reservedBytes)
	if err != nil || uses != wantUses || rows != wantRows || reservedBytes != wantBytes {
		t.Fatalf("charges = (%d uses, %d rows, %d bytes), %v; want (%d, %d, %d)",
			uses, rows, reservedBytes, err, wantUses, wantRows, wantBytes)
	}
}

func TestRelayFriendRequestQueueRollsBackOnSQLiteFailure(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	envelope := testFriendRequestEnvelope(now)
	queue := FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 128, MaxReservations: 1}
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `
		CREATE TRIGGER reject_friend_reservation BEFORE INSERT ON relay_friend_request_reservations
		BEGIN
			SELECT CASE WHEN EXISTS (SELECT 1 FROM relay_friend_code_uses WHERE request_id = NEW.request_id)
				THEN RAISE(ABORT, 'fixture rejects reservation after use')
				ELSE RAISE(ABORT, 'fixture expected existing use') END;
		END`); err != nil {
		t.Fatal(err)
	}
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		_, err := ReserveFriendRequest(ctx, tx, scope, now, bearer, queue, envelope)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "fixture rejects reservation after use") {
		t.Fatalf("expected SQLite to reject the reservation after code use, got %v", err)
	}
	expectFriendRequestCharges(t, db, 0, 0, 0)
	if _, err := db.ExecContext(ctx, "DROP TRIGGER reject_friend_reservation"); err != nil {
		t.Fatal(err)
	}
	got := reserveTestFriendRequest(t, db, scope, now, bearer, queue, envelope, nil)
	if got.Duplicate || !got.ExpiresAt.Equal(envelope.QueueExpiresAt) {
		t.Fatalf("admission after SQLite rollback = %+v", got)
	}
	expectFriendRequestCharges(t, db, 1, 1, int64(len(envelope.Ciphertext)))
}

func TestRelayFriendRequestQueueLimits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		queue FriendRequestQueueLimits
	}{
		{"count", FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 1}},
		{"bytes", FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 64, MaxReservations: 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, now, scope, limits, issue := newFriendCodeFixture(t)
			issue.UseLimit = 3
			bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
			envelope := testFriendRequestEnvelope(now)
			oversized := envelope
			oversized.Ciphertext = make([]byte, tc.queue.MaxEnvelopeBytes+1)
			reserveTestFriendRequest(t, db, scope, now, bearer, tc.queue, oversized, ErrFriendRequestQueueFull)
			expectFriendRequestCharges(t, db, 0, 0, 0)

			envelope.Ciphertext = bytes.Repeat([]byte{0xa7}, 64)
			first := reserveTestFriendRequest(t, db, scope, now, bearer, tc.queue, envelope, nil)
			retry := envelope
			retry.QueueExpiresAt = now.Add(time.Hour)
			duplicate := reserveTestFriendRequest(t, db, scope, now.Add(time.Second), bearer, tc.queue, retry, nil)
			if !duplicate.Duplicate || !duplicate.ExpiresAt.Equal(first.ExpiresAt) {
				t.Fatalf("retry at capacity = %+v, first = %+v", duplicate, first)
			}
			next := envelope
			next.RequestID = "request-2"
			next.Ciphertext = []byte{0xb8}
			reserveTestFriendRequest(t, db, scope, now, bearer, tc.queue, next, ErrFriendRequestQueueFull)
			expectFriendRequestCharges(t, db, 1, 1, 64)
		})
	}
}

func TestRelayFriendRequestQueueScopesAndStoresOnlyMetadata(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	issue.UseLimit = 2
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	envelope := testFriendRequestEnvelope(now)
	queue := FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 128, MaxReservations: 1}
	reserveTestFriendRequest(t, db, scope, now, bearer, queue, envelope, nil)
	changed := envelope
	changed.Ciphertext = bytes.Clone(envelope.Ciphertext)
	changed.Ciphertext[0] ^= 1
	reserveTestFriendRequest(t, db, scope, now, bearer, queue, changed, ErrFriendRequestConflict)
	invalidBearer := strings.Repeat("A", 43)
	reserveTestFriendRequest(t, db, scope, now, invalidBearer, queue, changed, ErrFriendCodeUnavailable)
	changed.Ciphertext = changed.Ciphertext[1:]
	reserveTestFriendRequest(t, db, scope, now, bearer, queue, changed, ErrFriendRequestConflict)
	changed = envelope
	changed.RecipientID = "other-recipient"
	reserveTestFriendRequest(t, db, scope, now, bearer, queue, changed, ErrFriendCodeUnavailable)
	newGeneration := scope
	newGeneration.GenerationID = "generation-2"
	reserveTestFriendRequest(t, db, newGeneration, now, bearer, queue, envelope, ErrFriendCodeUnavailable)
	newBearer := issueTestFriendCode(t, db, newGeneration, now, limits, issue, nil)
	if got := reserveTestFriendRequest(t, db, newGeneration, now, newBearer, queue, envelope, nil); got.Duplicate {
		t.Fatal("the same request ID in a new generation was treated as a replay")
	}
	expectFriendRequestCharges(t, db, 2, 2, 2*int64(len(envelope.Ciphertext)))

	var filename string
	if err := db.QueryRowContext(t.Context(), "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&filename); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(envelope.Ciphertext)
	if !bytes.Contains(data, digest[:]) || bytes.Contains(data, envelope.Ciphertext) {
		t.Fatal("SQLite pages should contain the ciphertext digest without the envelope body")
	}
}

func TestRelayFriendRequestQueueReplayRequiresMatchingJournal(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	envelope := testFriendRequestEnvelope(now)
	queue := FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 128, MaxReservations: 1}
	reserveTestFriendRequest(t, db, scope, now, bearer, queue, envelope, nil)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, "UPDATE relay_friend_request_reservations SET ciphertext_bytes = ciphertext_bytes + 1"); err != nil {
		t.Fatal(err)
	}
	reserveTestFriendRequest(t, db, scope, now, bearer, queue, envelope, ErrFriendRequestJournal)
	expectFriendRequestCharges(t, db, 1, 1, int64(len(envelope.Ciphertext)+1))
	if _, err := db.ExecContext(ctx, "DELETE FROM relay_friend_request_reservations"); err != nil {
		t.Fatal(err)
	}
	reserveTestFriendRequest(t, db, scope, now, bearer, queue, envelope, ErrFriendRequestJournal)
	expectFriendRequestCharges(t, db, 1, 0, 0)
}

func TestRelayFriendRequestQueueConcurrentLastReservation(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	issue.UseLimit = 2
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	queue := FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 1}
	ctx := t.Context()
	start, results := make(chan struct{}), make(chan error, 2)
	for _, id := range []string{"request-1", "request-2"} {
		envelope := testFriendRequestEnvelope(now)
		envelope.RequestID = id
		go func() {
			<-start
			results <- grantTxn(ctx, db, func(tx *sql.Tx) error {
				admission, err := ReserveFriendRequest(ctx, tx, scope, now, bearer, queue, envelope)
				if admission.Duplicate {
					return errors.New("distinct requests cannot share a reservation")
				}
				return err
			})
		}()
	}
	close(start)
	var admitted, rejected int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			admitted++
		case errors.Is(err, ErrFriendRequestQueueFull):
			rejected++
		default:
			t.Fatalf("concurrent reservation = %v", err)
		}
	}
	if admitted != 1 || rejected != 1 {
		t.Fatalf("concurrent results = %d admitted, %d rejected", admitted, rejected)
	}
	expectFriendRequestCharges(t, db, 1, 1, int64(len(testFriendRequestEnvelope(now).Ciphertext)))
}
