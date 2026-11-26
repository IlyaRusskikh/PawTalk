package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

type publicationTestBroker struct {
	key          string
	stored       *BrokerFriendRequest
	ciphertext   []byte
	lookups      int
	puts         int
	lookupErrors map[int]error
	firstLookup  func(context.Context) error
	putError     error
}

func (broker *publicationTestBroker) Lookup(ctx context.Context, key string) (*BrokerFriendRequest, error) {
	broker.lookups++
	if broker.lookups == 1 && broker.firstLookup != nil {
		if err := broker.firstLookup(ctx); err != nil {
			return nil, err
		}
	}
	if err := broker.lookupErrors[broker.lookups]; err != nil {
		return nil, err
	}
	if broker.stored == nil || broker.key != key {
		return nil, nil
	}
	stored := *broker.stored
	return &stored, nil
}

func (broker *publicationTestBroker) PutIfAbsent(_ context.Context, key string, ciphertext []byte, expiresAt time.Time) error {
	broker.puts++
	if broker.stored != nil {
		return errors.New("fixture already holds a broker record")
	}
	broker.key = key
	broker.ciphertext = bytes.Clone(ciphertext)
	broker.stored = &BrokerFriendRequest{
		Sequence: 41, CiphertextBytes: int64(len(ciphertext)),
		CiphertextDigest: sha256.Sum256(ciphertext), ExpiresAt: expiresAt,
	}
	return broker.putError
}

func publicationTestQueue() FriendRequestQueueLimits {
	return FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 128, MaxReservations: 1}
}

func expectFriendRequestPublications(t *testing.T, db *sql.DB, wantCount, wantSequence int64) {
	t.Helper()
	var count, sequence int64
	err := db.QueryRowContext(t.Context(), `SELECT COUNT(*), COALESCE(MAX(broker_sequence), 0)
		FROM relay_friend_request_publications`).Scan(&count, &sequence)
	if err != nil || count != wantCount || sequence != wantSequence {
		t.Fatalf("publication journal = (%d rows, sequence %d), %v; want (%d, %d)",
			count, sequence, err, wantCount, wantSequence)
	}
}

func TestRelayFriendRequestPublicationRequiresCommittedReservation(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	envelope := testFriendRequestEnvelope(now)
	ctx := t.Context()
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	rollback := errors.New("fixture aborts reservation")
	err := grantTxn(ctx, db, func(tx *sql.Tx) error {
		if _, err := ReserveFriendRequest(ctx, tx, scope, now, bearer, publicationTestQueue(), envelope); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	broker := &publicationTestBroker{}
	sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, func() time.Time { return now }, envelope)
	if sequence != 0 || !errors.Is(err, ErrFriendRequestJournal) || broker.lookups != 0 || broker.puts != 0 {
		t.Fatalf("publish without committed reservation = (%d, %v), broker calls (%d, %d)",
			sequence, err, broker.lookups, broker.puts)
	}
	expectFriendRequestCharges(t, db, 0, 0, 0)
	expectFriendRequestPublications(t, db, 0, 0)
}

func TestRelayFriendRequestPublicationUsesExactBrokerReadback(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	envelope := testFriendRequestEnvelope(now)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	admission := reserveTestFriendRequest(t, db, scope, now, bearer, publicationTestQueue(), envelope, nil)
	ctx := t.Context()
	clock := func() time.Time { return now }
	unknown := errors.New("fixture broker lookup unavailable")
	unknownBroker := &publicationTestBroker{lookupErrors: map[int]error{1: unknown}}
	if sequence, err := PublishReservedFriendRequest(ctx, db, unknownBroker, scope, clock, envelope); sequence != 0 ||
		!errors.Is(err, unknown) || unknownBroker.puts != 0 {
		t.Fatalf("unknown initial lookup = (%d, %v), puts %d", sequence, err, unknownBroker.puts)
	}
	expectFriendRequestPublications(t, db, 0, 0)

	broker := &publicationTestBroker{putError: errors.New("fixture lost broker write response"),
		lookupErrors: map[int]error{2: unknown}}
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 0 ||
		!errors.Is(err, ErrFriendRequestBrokerPending) || !errors.Is(err, broker.putError) || !errors.Is(err, unknown) {
		t.Fatalf("uncertain broker write = (%d, %v)", sequence, err)
	}
	if broker.puts != 1 || broker.lookups != 2 || broker.stored == nil ||
		!bytes.Equal(broker.ciphertext, envelope.Ciphertext) || !broker.stored.ExpiresAt.Equal(admission.ExpiresAt) {
		t.Fatal("broker did not receive the reserved ciphertext and deadline exactly once")
	}
	expectFriendRequestPublications(t, db, 0, 0)
	for range 2 {
		if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 41 || err != nil {
			t.Fatalf("recover stored request = (%d, %v)", sequence, err)
		}
	}
	if broker.puts != 1 || broker.lookups != 4 {
		t.Fatalf("recovery must read without rewriting: %d lookups, %d puts", broker.lookups, broker.puts)
	}
	expectFriendRequestPublications(t, db, 1, 41)
	broker.stored = nil
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 0 ||
		!errors.Is(err, ErrFriendRequestBrokerMissing) || broker.puts != 1 {
		t.Fatalf("confirmed journal with absent broker bytes = (%d, %v), puts %d", sequence, err, broker.puts)
	}
	expectFriendRequestPublications(t, db, 1, 41)
}

func TestRelayFriendRequestPublicationJournalRollbackReusesBrokerSequence(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	envelope := testFriendRequestEnvelope(now)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	reserveTestFriendRequest(t, db, scope, now, bearer, publicationTestQueue(), envelope, nil)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER reject_publication AFTER INSERT ON relay_friend_request_publications
		BEGIN SELECT RAISE(ABORT, 'fixture rejects publication journal'); END`); err != nil {
		t.Fatal(err)
	}
	broker := &publicationTestBroker{}
	clock := func() time.Time { return now }
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 0 ||
		err == nil || !strings.Contains(err.Error(), "fixture rejects publication journal") {
		t.Fatalf("journal insertion failure = (%d, %v)", sequence, err)
	}
	expectFriendRequestPublications(t, db, 0, 0)
	expectFriendRequestCharges(t, db, 1, 1, int64(len(envelope.Ciphertext)))
	if _, err := db.ExecContext(ctx, "DROP TRIGGER reject_publication"); err != nil {
		t.Fatal(err)
	}
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 41 || err != nil || broker.puts != 1 {
		t.Fatalf("recover journal = (%d, %v), puts %d", sequence, err, broker.puts)
	}
	expectFriendRequestPublications(t, db, 1, 41)
}

func TestRelayFriendRequestPublicationRejectsMismatchedMetadata(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	envelope := testFriendRequestEnvelope(now)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	reserveTestFriendRequest(t, db, scope, now, bearer, publicationTestQueue(), envelope, nil)
	ctx := t.Context()
	clock := func() time.Time { return now }
	broker := &publicationTestBroker{}
	changed := envelope
	changed.RecipientID = "wrong-recipient"
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, changed); sequence != 0 || !errors.Is(err, ErrFriendRequestConflict) {
		t.Fatalf("wrong recipient = (%d, %v)", sequence, err)
	}
	changed = envelope
	changed.Ciphertext = bytes.Clone(envelope.Ciphertext)
	changed.Ciphertext[0] ^= 1
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, changed); sequence != 0 || !errors.Is(err, ErrFriendRequestConflict) {
		t.Fatalf("wrong ciphertext = (%d, %v)", sequence, err)
	}
	if broker.lookups != 0 || broker.puts != 0 {
		t.Fatal("conflicting envelope reached the broker")
	}
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 41 || err != nil {
		t.Fatalf("publish valid envelope = (%d, %v)", sequence, err)
	}
	valid := *broker.stored
	for _, tc := range []struct {
		name   string
		mutate func(*BrokerFriendRequest)
	}{
		{"sequence", func(record *BrokerFriendRequest) { record.Sequence++ }},
		{"byte count", func(record *BrokerFriendRequest) { record.CiphertextBytes++ }},
		{"digest", func(record *BrokerFriendRequest) { record.CiphertextDigest[0] ^= 1 }},
		{"expiry", func(record *BrokerFriendRequest) { record.ExpiresAt = record.ExpiresAt.Add(time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*broker.stored = valid
			tc.mutate(broker.stored)
			if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 0 ||
				!errors.Is(err, ErrFriendRequestBrokerConflict) || broker.puts != 1 {
				t.Fatalf("mismatched broker record = (%d, %v), puts %d", sequence, err, broker.puts)
			}
			expectFriendRequestPublications(t, db, 1, 41)
		})
	}
}

func TestRelayFriendRequestPublicationChecksCurrentExpiryAndGrant(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	issue.ExpiresAt = now.Add(time.Minute)
	envelope := testFriendRequestEnvelope(now)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	admission := reserveTestFriendRequest(t, db, scope, now, bearer, publicationTestQueue(), envelope, nil)
	ctx := t.Context()
	broker := &publicationTestBroker{}
	expired := func() time.Time { return admission.ExpiresAt }
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, expired, envelope); sequence != 0 ||
		!errors.Is(err, ErrFriendCodeUnavailable) || broker.lookups != 0 || broker.puts != 0 {
		t.Fatalf("publish at request deadline = (%d, %v)", sequence, err)
	}
	// The code may expire while the admitted request is still valid.
	later := now.Add(2 * time.Minute)
	clock := func() time.Time { return later }
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 41 || err != nil {
		t.Fatalf("publish admitted request after code expiry = (%d, %v)", sequence, err)
	}
	addFriendCodeGrant(t, db, now, "independent-grant", issue.RecipientID)
	revokeTestGrant(t, db, later, Revocation{GrantID: issue.IssuerGrantID}, nil)
	lookups := broker.lookups
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, clock, envelope); sequence != 0 ||
		!errors.Is(err, ErrFriendCodeUnavailable) || broker.lookups != lookups || broker.puts != 1 {
		t.Fatalf("publish after issuer revocation = (%d, %v)", sequence, err)
	}
	expectFriendRequestPublications(t, db, 1, 41)
}

func TestRelayFriendRequestPublicationRechecksAfterAbsentLookup(t *testing.T) {
	db, now, scope, limits, issue := newFriendCodeFixture(t)
	envelope := testFriendRequestEnvelope(now)
	bearer := issueTestFriendCode(t, db, scope, now, limits, issue, nil)
	reserveTestFriendRequest(t, db, scope, now, bearer, publicationTestQueue(), envelope, nil)
	broker := &publicationTestBroker{firstLookup: func(ctx context.Context) error {
		return grantTxn(ctx, db, func(tx *sql.Tx) error {
			return Revoke(ctx, tx, now, Revocation{GrantID: issue.IssuerGrantID})
		})
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if sequence, err := PublishReservedFriendRequest(ctx, db, broker, scope, func() time.Time { return now }, envelope); sequence != 0 ||
		!errors.Is(err, ErrFriendCodeUnavailable) || broker.lookups != 1 || broker.puts != 0 {
		t.Fatalf("issuer revoked during absent lookup = (%d, %v), broker calls (%d, %d)", sequence, err, broker.lookups, broker.puts)
	}
	expectFriendRequestPublications(t, db, 0, 0)
}
