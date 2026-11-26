package relaypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"
)

type deviceCleanupDelete struct {
	key      string
	sequence uint64
}

type deviceCleanupAbsence struct {
	key      string
	expected BrokerFriendRequest
}

var errFixturePublicationUnsettled = errors.New("fixture publication can still complete")

type deviceCleanupBroker struct {
	records        map[string]BrokerFriendRequest
	lookups        []string
	deletes        []deviceCleanupDelete
	confirmed      []deviceCleanupAbsence
	puts           uint64
	keepOnDelete   bool
	deleteError    error
	lookupFailures map[int]error
	unsettled      map[string]bool
}

func (broker *deviceCleanupBroker) ConfirmAbsent(_ context.Context, key string, expected BrokerFriendRequest) error {
	broker.confirmed = append(broker.confirmed, deviceCleanupAbsence{key: key, expected: expected})
	if _, exists := broker.records[key]; exists || broker.unsettled[key] {
		return errFixturePublicationUnsettled
	}
	return nil
}

func (broker *deviceCleanupBroker) Lookup(_ context.Context, key string) (*BrokerFriendRequest, error) {
	broker.lookups = append(broker.lookups, key)
	if err := broker.lookupFailures[len(broker.lookups)]; err != nil {
		return nil, err
	}
	record, ok := broker.records[key]
	if !ok {
		return nil, nil
	}
	return &record, nil
}

func (broker *deviceCleanupBroker) PutIfAbsent(_ context.Context, key string, ciphertext []byte, expiry time.Time) error {
	if _, exists := broker.records[key]; exists {
		return errors.New("fixture broker cannot replace an existing packet")
	}
	if broker.records == nil {
		broker.records = make(map[string]BrokerFriendRequest)
	}
	broker.puts++
	broker.records[key] = BrokerFriendRequest{
		Sequence: broker.puts + 40, CiphertextBytes: int64(len(ciphertext)),
		CiphertextDigest: sha256.Sum256(ciphertext), ExpiresAt: expiry,
	}
	return nil
}

func (broker *deviceCleanupBroker) Delete(_ context.Context, key string, sequence uint64) error {
	broker.deletes = append(broker.deletes, deviceCleanupDelete{key: key, sequence: sequence})
	if record, exists := broker.records[key]; !exists || record.Sequence != sequence {
		return errors.New("fixture broker refused an inexact delete")
	}
	if !broker.keepOnDelete {
		delete(broker.records, key)
	}
	return broker.deleteError
}

func cleanupTestPublish(t *testing.T, f deviceMailboxFixture, broker *deviceCleanupBroker, envelope DeviceEnvelope) DeviceMailboxRecord {
	t.Helper()
	f.reserve(t, envelope, nil)
	sequence, err := PublishDeviceEnvelope(t.Context(), f.db, broker, f.scope, f.clock, envelope)
	if err != nil || sequence == 0 {
		t.Fatalf("publish fixture = %d, %v", sequence, err)
	}
	row := f.read(t, envelope.DeviceEnvelopeAddress, nil)
	if row.Sequence != sequence {
		t.Fatal("fixture did not durably publish the exact sequence")
	}
	return row
}

func cleanupTestAcknowledge(t *testing.T, f deviceMailboxFixture, row DeviceMailboxRecord) {
	t.Helper()
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return AcknowledgeDeviceEnvelope(t.Context(), tx, f.scope, row, row.CiphertextDigest)
	}); err != nil {
		t.Fatal(err)
	}
}

func cleanupTestAckRows(t *testing.T, f deviceMailboxFixture, expected int) {
	t.Helper()
	var count int
	err := f.db.QueryRowContext(t.Context(), `
		SELECT COUNT(*) FROM relay_device_mailbox_ack WHERE relay_id = ? AND generation_id = ?`,
		f.scope.RelayID, f.scope.GenerationID).Scan(&count)
	if err != nil || count != expected {
		t.Fatalf("acknowledgements = %d, %v; want %d", count, err, expected)
	}
}

func reconcileCleanupTest(t *testing.T, f deviceMailboxFixture, broker *deviceCleanupBroker, batch, expected int) {
	t.Helper()
	if count, err := ReconcileDeviceMailbox(t.Context(), f.db, broker, f.scope, f.now, batch); err != nil || count != expected {
		t.Fatalf("reconcile = %d, %v; want %d, nil", count, err, expected)
	}
}

func TestDeviceMailboxCleanupReclaimsAckCapacityAndRetainsReplayMarker(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.limits.MaxReservations = 1
	f.limits.MaxReservedBytes = int64(len(f.envelope.Ciphertext))
	f.limits.MaxRetainedReservations = 2
	broker := &deviceCleanupBroker{}
	first := cleanupTestPublish(t, f, broker, f.envelope)
	cleanupTestAcknowledge(t, f, first)
	next := f.envelope
	next.EnvelopeID = "next"
	next.ExpiresAt = next.ExpiresAt.Add(time.Minute)
	f.reserve(t, next, ErrDeviceMailboxFull)

	f.now = f.now.Add(time.Second)
	reconcileCleanupTest(t, f, broker, 2, 1)
	firstKey := deviceEnvelopeBrokerKey(f.scope, first.DeviceEnvelopeKey)
	if len(broker.records) != 0 || len(broker.deletes) != 1 || broker.deletes[0] != (deviceCleanupDelete{firstKey, first.Sequence}) {
		t.Fatal("cleanup did not remove the exact acknowledged broker packet")
	}
	cleanupTestAckRows(t, f, 1)
	if got := f.reserve(t, f.envelope, nil); got.Sequence != first.Sequence || !got.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatal("settled replay lost its original sequence or expiry")
	}
	changed := f.envelope
	changed.Ciphertext = bytes.Clone(changed.Ciphertext)
	changed.Ciphertext[0] ^= 1
	f.reserve(t, changed, ErrDeviceEnvelopeConflict)
	changed = f.envelope
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Millisecond)
	f.reserve(t, changed, ErrDeviceEnvelopeConflict)
	sequence, err := PublishDeviceEnvelope(t.Context(), f.db, broker, f.scope, f.clock, f.envelope)
	if (err != nil && !errors.Is(err, ErrDeviceEnvelopeBrokerMissing)) || (err == nil && sequence != first.Sequence) {
		t.Fatalf("settled publication returned unexpected sequence or error: %d, %v", sequence, err)
	}
	if broker.puts != 1 {
		t.Fatal("settled replay resurrected broker bytes")
	}
	reconcileCleanupTest(t, f, broker, 2, 0)
	if len(broker.deletes) != 1 {
		t.Fatal("repeat cleanup issued another physical delete")
	}

	second := cleanupTestPublish(t, f, broker, next)
	cleanupTestAcknowledge(t, f, second)
	reconcileCleanupTest(t, f, broker, 2, 1)
	cleanupTestAckRows(t, f, 2)
	third := next
	third.EnvelopeID = "third"
	f.reserve(t, third, ErrDeviceMailboxFull)

	f.now = first.ExpiresAt
	reconcileCleanupTest(t, f, broker, 2, 1)
	cleanupTestAckRows(t, f, 1)
	f.read(t, f.envelope.DeviceEnvelopeAddress, ErrDeviceEnvelopeUnavailable)
	f.reserve(t, third, nil)
	if len(broker.deletes) != 2 {
		t.Fatal("expiry of an already released record deleted broker data again")
	}
}

func TestDeviceMailboxCleanupExpiresUncertainPublications(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	broker := &deviceCleanupBroker{deleteError: errors.New("fixture delete acknowledgement was lost")}
	first := f.reserve(t, f.envelope, nil)
	key := deviceEnvelopeBrokerKey(f.scope, first.DeviceEnvelopeKey)
	if err := broker.PutIfAbsent(t.Context(), key, f.envelope.Ciphertext, first.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	unpublished := f.envelope
	unpublished.EnvelopeID = "staged-without-broker"
	f.reserve(t, unpublished, nil)
	f.row(t, 0)

	f.now = first.ExpiresAt.Add(-time.Millisecond)
	reconcileCleanupTest(t, f, broker, 2, 0)
	if len(broker.lookups) != 0 || len(broker.deletes) != 0 {
		t.Fatal("cleanup touched an unexpired reservation")
	}
	f.now = first.ExpiresAt
	reconcileCleanupTest(t, f, broker, 2, 2)
	f.charges(t, 0, 0)
	if len(broker.records) != 0 || len(broker.deletes) != 1 || broker.deletes[0] != (deviceCleanupDelete{key, 41}) {
		t.Fatal("uncertain publish was not removed by its exact matching broker identity")
	}
	var investigated int
	for _, lookedUp := range broker.lookups {
		if lookedUp == key {
			investigated++
		}
	}
	if investigated < 2 {
		t.Fatal("cleanup did not recheck the broker after uncertain deletion")
	}
	reconcileCleanupTest(t, f, broker, 2, 0)
}

func TestDeviceMailboxCleanupWaitsForPublicationFenceAfterEmptyLookup(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.limits.MaxReservations = 1
	f.limits.MaxRetainedReservations = 2
	row := f.reserve(t, f.envelope, nil)
	key := deviceEnvelopeBrokerKey(f.scope, row.DeviceEnvelopeKey)
	broker := &deviceCleanupBroker{unsettled: map[string]bool{key: true}}
	f.now = row.ExpiresAt
	next := f.envelope
	next.EnvelopeID = "after-fenced-publication"
	next.ExpiresAt = f.now.Add(time.Minute)
	verifyRetained := func() {
		t.Helper()
		count, err := ReconcileDeviceMailbox(t.Context(), f.db, broker, f.scope, f.now, 1)
		if count != 0 || !errors.Is(err, errFixturePublicationUnsettled) {
			t.Fatalf("cleanup accepted unconfirmed absence: %d, %v", count, err)
		}
		f.charges(t, 1, row.CiphertextBytes)
		f.reserve(t, next, ErrDeviceMailboxFull)
	}
	verifyRetained()
	if len(broker.lookups) != 1 || len(broker.deletes) != 0 || len(broker.confirmed) != 1 {
		t.Fatal("empty lookup did not request confirmation without issuing a delete")
	}

	// A previously unsettled publication can materialize after the empty read.
	if err := broker.PutIfAbsent(t.Context(), key, f.envelope.Ciphertext, row.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	verifyRetained()
	if len(broker.records) != 0 || len(broker.deletes) != 1 || broker.deletes[0] != (deviceCleanupDelete{key, 41}) {
		t.Fatal("late publication was not removed by its exact broker key and sequence")
	}
	if len(broker.confirmed) != 2 {
		t.Fatal("post-delete empty lookup did not confirm the publication fence")
	}

	delete(broker.unsettled, key)
	reconcileCleanupTest(t, f, broker, 1, 1)
	f.charges(t, 0, 0)
	f.reserve(t, next, nil)
	if len(broker.deletes) != 1 || len(broker.confirmed) != 3 {
		t.Fatal("successful retry issued an extra delete or missed the final fence confirmation")
	}
	// An absent, uncommitted publication has no known sequence. A matching
	// payload observed and deleted in this call contributes its exact sequence.
	for index, sequence := range []uint64{0, 41, 0} {
		confirmation := broker.confirmed[index]
		want := BrokerFriendRequest{Sequence: sequence, CiphertextBytes: row.CiphertextBytes,
			CiphertextDigest: row.CiphertextDigest, ExpiresAt: row.ExpiresAt}
		got := confirmation.expected
		if confirmation.key != key || got.Sequence != want.Sequence || got.CiphertextBytes != want.CiphertextBytes ||
			got.CiphertextDigest != want.CiphertextDigest || !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("absence confirmation %d used a different key or metadata: %+v, want %+v", index, got, want)
		}
	}
}

func TestDeviceMailboxCleanupRetainsQuotaWhilePhysicalDeleteIsUncertain(t *testing.T) {
	for _, physicallyDeleted := range []bool{false, true} {
		f := newDeviceMailboxFixture(t)
		f.limits.MaxReservations = 1
		f.limits.MaxRetainedReservations = 2
		broker := &deviceCleanupBroker{deleteError: errors.New("fixture delete result is unknown"), keepOnDelete: !physicallyDeleted}
		row := cleanupTestPublish(t, f, broker, f.envelope)
		cleanupTestAcknowledge(t, f, row)
		broker.lookups = nil
		if physicallyDeleted {
			broker.lookupFailures = map[int]error{2: errors.New("fixture confirmation read unavailable")}
		}
		if count, err := ReconcileDeviceMailbox(t.Context(), f.db, broker, f.scope, f.now, 1); count != 0 || err == nil {
			t.Fatalf("unconfirmed deletion released quota: %d, %v", count, err)
		}
		if len(broker.deletes) != 1 || len(broker.lookups) != 2 {
			t.Fatal("uncertain broker deletion was not checked exactly once")
		}
		next := f.envelope
		next.EnvelopeID = "after-uncertain"
		f.reserve(t, next, ErrDeviceMailboxFull)
		broker.deleteError = nil
		broker.keepOnDelete = false
		broker.lookupFailures = nil
		reconcileCleanupTest(t, f, broker, 1, 1)
		f.reserve(t, next, nil)
		wantDeletes := 2
		if physicallyDeleted {
			wantDeletes = 1
		}
		if len(broker.deletes) != wantDeletes {
			t.Fatalf("recovery delete attempts = %d, want %d", len(broker.deletes), wantDeletes)
		}
	}
}

func TestDeviceMailboxCleanupNeverDeletesInconsistentBrokerMetadata(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*BrokerFriendRequest)
	}{
		{"sequence", func(record *BrokerFriendRequest) { record.Sequence++ }},
		{"size", func(record *BrokerFriendRequest) { record.CiphertextBytes++ }},
		{"digest", func(record *BrokerFriendRequest) { record.CiphertextDigest[0] ^= 1 }},
		{"expiry", func(record *BrokerFriendRequest) { record.ExpiresAt = record.ExpiresAt.Add(time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceMailboxFixture(t)
			f.limits.MaxReservations = 1
			f.limits.MaxRetainedReservations = 2
			broker := &deviceCleanupBroker{}
			row := cleanupTestPublish(t, f, broker, f.envelope)
			cleanupTestAcknowledge(t, f, row)
			key := deviceEnvelopeBrokerKey(f.scope, row.DeviceEnvelopeKey)
			record := broker.records[key]
			tc.mutate(&record)
			broker.records[key] = record
			if count, err := ReconcileDeviceMailbox(t.Context(), f.db, broker, f.scope, f.now, 1); count != 0 ||
				!errors.Is(err, ErrDeviceEnvelopeBrokerConflict) {
				t.Fatalf("mismatched broker metadata reconciled: %d, %v", count, err)
			}
			if len(broker.deletes) != 0 || len(broker.records) != 1 {
				t.Fatal("metadata mismatch reached physical delete")
			}
			next := f.envelope
			next.EnvelopeID = "quota-still-held"
			f.reserve(t, next, ErrDeviceMailboxFull)
			cleanupTestAckRows(t, f, 1)
		})
	}
}

func TestDeviceMailboxCleanupRecoversAfterBrokerDeleteAndFailedSQLiteCommit(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	broker := &deviceCleanupBroker{}
	row := cleanupTestPublish(t, f, broker, f.envelope)
	cleanupTestAcknowledge(t, f, row)
	f.now = row.ExpiresAt
	// The deleting statement succeeds. A deferred foreign key rejects the
	// actual SQLite commit after the broker already removed its packet.
	if _, err := f.db.ExecContext(t.Context(), `
		CREATE TABLE fixture_cleanup_parent (id INTEGER PRIMARY KEY) STRICT;
		CREATE TABLE fixture_cleanup_child (
			id INTEGER REFERENCES fixture_cleanup_parent(id) DEFERRABLE INITIALLY DEFERRED) STRICT;
		CREATE TRIGGER fixture_reject_cleanup_commit AFTER DELETE ON relay_device_mailbox
		BEGIN INSERT INTO fixture_cleanup_child(id) VALUES (1); END;`); err != nil {
		t.Fatal(err)
	}
	if count, err := ReconcileDeviceMailbox(t.Context(), f.db, broker, f.scope, f.now, 1); count != 0 || err == nil {
		t.Fatalf("reconcile succeeded despite deferred commit failure: %d, %v", count, err)
	}
	if len(broker.deletes) != 1 || len(broker.records) != 0 {
		t.Fatal("commit failure did not follow one completed physical deletion")
	}
	f.charges(t, 1, row.CiphertextBytes)
	cleanupTestAckRows(t, f, 1)
	if _, err := f.db.ExecContext(t.Context(), "DROP TRIGGER fixture_reject_cleanup_commit"); err != nil {
		t.Fatal(err)
	}
	reconcileCleanupTest(t, f, broker, 1, 1)
	f.charges(t, 0, 0)
	cleanupTestAckRows(t, f, 0)
	if len(broker.deletes) != 1 {
		t.Fatal("journal retry tried to delete an already absent broker packet")
	}
}

func TestDeviceMailboxCleanupBatchesOnlyItsRelayAndGeneration(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.limits.MaxReservations = 4
	f.limits.MaxReservedBytes = 512
	broker := &deviceCleanupBroker{}
	currentKeys := make(map[string]bool)
	for _, id := range []string{"first", "second", "third"} {
		envelope := f.envelope
		envelope.EnvelopeID = id
		row := cleanupTestPublish(t, f, broker, envelope)
		currentKeys[deviceEnvelopeBrokerKey(f.scope, row.DeviceEnvelopeKey)] = true
	}
	otherRelay, otherGeneration := f, f
	otherRelay.scope.RelayID = "another-relay"
	otherGeneration.scope.GenerationID = "another-generation"
	for _, foreign := range []deviceMailboxFixture{otherRelay, otherGeneration} {
		envelope := foreign.envelope
		envelope.EnvelopeID = "first"
		cleanupTestPublish(t, foreign, broker, envelope)
	}
	f.now = f.envelope.ExpiresAt
	for _, invalid := range []int{0, 65} {
		if count, err := ReconcileDeviceMailbox(t.Context(), f.db, broker, f.scope, f.now, invalid); count != 0 || err == nil {
			t.Fatalf("invalid cleanup batch %d accepted: %d, %v", invalid, count, err)
		}
	}
	if len(broker.deletes) != 0 {
		t.Fatal("invalid batch touched broker")
	}
	reconcileCleanupTest(t, f, broker, 2, 2)
	f.charges(t, 1, int64(len(f.envelope.Ciphertext)))
	reconcileCleanupTest(t, f, broker, 2, 1)
	reconcileCleanupTest(t, f, broker, 2, 0)
	for _, deletion := range broker.deletes {
		if !currentKeys[deletion.key] {
			t.Fatal("batch attempted to delete another scope or repeat a broker key")
		}
		delete(currentKeys, deletion.key)
	}
	if len(currentKeys) != 0 || len(broker.records) != 2 {
		t.Fatal("batch did not remove exactly the three packets in its scope")
	}
	f.charges(t, 0, 0)
	otherRelay.charges(t, 1, int64(len(f.envelope.Ciphertext)))
	otherGeneration.charges(t, 1, int64(len(f.envelope.Ciphertext)))
}

func TestDeviceMailboxCleanupSweepAdvancesPastConflictsAndWraps(t *testing.T) {
	f := newDeviceMailboxFixture(t)
	f.limits.MaxReservations = 4
	broker := &deviceCleanupBroker{}
	first := f.envelope
	first.EnvelopeID = "a-first"
	second := first
	second.EnvelopeID = "b-second"
	firstRow := cleanupTestPublish(t, f, broker, first)
	cleanupTestPublish(t, f, broker, second)
	firstKey := deviceEnvelopeBrokerKey(f.scope, firstRow.DeviceEnvelopeKey)
	exact := broker.records[firstKey]
	conflicting := exact
	conflicting.CiphertextDigest[0] ^= 1
	broker.records[firstKey] = conflicting
	f.now = first.ExpiresAt

	var sweep DeviceMailboxCleanupSweep
	reconcile := func(wantCount int, wantErr error) {
		t.Helper()
		count, err := sweep.Reconcile(t.Context(), f.db, broker, f.scope, f.now, 1)
		if count != wantCount || !errors.Is(err, wantErr) {
			t.Fatalf("reconciled %d, %v; want %d, %v", count, err, wantCount, wantErr)
		}
	}
	reconcile(0, ErrDeviceEnvelopeBrokerConflict)
	arrival := second
	arrival.EnvelopeID = "c-arrived-during-sweep"
	arrival.ExpiresAt = f.now.Add(time.Second)
	arrivalRow := cleanupTestPublish(t, f, broker, arrival)
	cleanupTestAcknowledge(t, f, arrivalRow)
	reconcile(1, nil)
	f.charges(t, 2, firstRow.CiphertextBytes+arrivalRow.CiphertextBytes)
	if len(broker.deletes) != 1 || broker.deletes[0].key == firstKey {
		t.Fatal("conflicting earlier record prevented progress or was deleted")
	}
	broker.records[firstKey] = exact
	reconcile(0, nil) // The arrival falls beyond the current sweep.
	reconcile(1, nil)
	f.charges(t, 1, arrivalRow.CiphertextBytes)
	if len(broker.deletes) != 2 || broker.deletes[1].key != firstKey {
		t.Fatal("sweep did not return to the earlier record after its conflict cleared")
	}
	reconcile(1, nil)
	f.charges(t, 1, arrivalRow.CiphertextBytes)
	var released int
	if err := f.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM relay_device_mailbox_released").Scan(&released); err != nil ||
		released != 1 || len(broker.records) != 0 {
		t.Fatalf("arrival should retain one released receipt and no broker payload: %d, %v", released, err)
	}
}
