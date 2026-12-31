package relaypolicy

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func finalizeTestSplitApproval(t *testing.T, scope FriendCodeScope, a *DeviceMailboxBudgetSplitApproval) {
	t.Helper()
	a.QueueMaxReservations = 32
	a.QueueMaxRetainedReservations = 32
	a.QueueMaxReservedBytes = 8192
	a.FirstContactBytes = 1024
	a.TotalStoreBytes = a.MailboxBytes + a.FirstContactBytes
	digest, err := DeviceMailboxBudgetSplitDigest(scope, *a)
	if err != nil {
		t.Fatal(err)
	}
	a.DecisionDigest = digest
}

func newDeviceBrokerBudgetFixture(t *testing.T) deviceMailboxFixture {
	t.Helper()
	f := newDeviceMailboxFixture(t)
	stream, err := DeviceMailboxBrokerStreamID(f.scope)
	if err != nil {
		t.Fatal(err)
	}
	f.limits.MaxReservations = 8
	f.limits.MaxRetainedReservations = 8
	f.limits.MaxReservedBytes = 1024
	f.limits.DeviceBrokerBudget = &DeviceMailboxBrokerBudget{
		StreamID: stream, MaxRecords: 8, MaxBytes: 4096, PayloadOverheadBytes: 10, MarkerBytes: 20,
	}
	return f
}

func TestDeviceMailboxBudgetSplitKeepsFullV1AndChargesV2Separately(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	f.limits.DeviceBrokerBudget.MaxRecords = 1
	provisionTestDeviceBrokerBudget(t, f, nil)
	f.reserve(t, f.envelope, nil)
	second := f.envelope
	second.EnvelopeID = "ordinary-v1-over-capacity"
	f.reserve(t, second, ErrDeviceMailboxFull)
	v2 := second
	v2.EnvelopeID = DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", f.now.UnixMilli()) + strings.Repeat("a", 40)
	v2.ExpiresAt = f.now.Add(time.Hour)
	f.reserve(t, v2, ErrDeviceEnvelopeUnavailable)
	provisionTestDeviceBrokerSplit(t, &f)
	correctDigest := f.limits.DeviceBrokerV2DecisionDigest
	f.limits.DeviceBrokerV2DecisionDigest = strings.Repeat("b", 64)
	f.reserve(t, v2, ErrDeviceMailboxJournal)
	f.limits.DeviceBrokerV2DecisionDigest = correctDigest
	f.reserve(t, v2, nil)
	f.reserve(t, second, ErrDeviceMailboxFull)
	var v1Slots, v2Slots int
	if err := f.db.QueryRowContext(t.Context(), `SELECT
		(SELECT COUNT(*) FROM relay_device_mailbox_broker_slots),
		(SELECT COUNT(*) FROM relay_device_mailbox_broker_slots_v2)`).Scan(&v1Slots, &v2Slots); err != nil || v1Slots != 1 || v2Slots != 1 {
		t.Fatalf("separate physical reservations v1=%d v2=%d: %v", v1Slots, v2Slots, err)
	}
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		pinnedV1, err := InspectDeviceMailboxBrokerBudget(t.Context(), tx, f.scope, *f.limits.DeviceBrokerBudget)
		if err != nil || !pinnedV1 {
			return errors.Join(ErrDeviceMailboxJournal, err)
		}
		pinnedV2, err := InspectDeviceMailboxBrokerBudgetV2(t.Context(), tx, f.scope,
			*f.limits.DeviceBrokerV2Budget, f.limits.DeviceBrokerV2DecisionDigest)
		if err != nil || !pinnedV2 {
			return errors.Join(ErrDeviceMailboxJournal, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceMailboxBudgetSplitRejectsShrinkAndRollback(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	provisionTestDeviceBrokerBudget(t, f, nil)
	f.reserve(t, f.envelope, nil)
	stream, err := DeviceMailboxBrokerStreamV2ID(f.scope)
	if err != nil {
		t.Fatal(err)
	}
	v2 := DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 2, MaxBytes: 512,
		PayloadOverheadBytes: 10, MarkerBytes: 20}
	approval := DeviceMailboxBudgetSplitApproval{PreviousV1: *f.limits.DeviceBrokerBudget,
		NextV1: *f.limits.DeviceBrokerBudget, V2: v2,
		MailboxBytes: f.limits.DeviceBrokerBudget.MaxBytes + v2.MaxBytes}
	approval.NextV1.MaxRecords = 1
	approval.NextV1.MaxBytes = 20
	approval.MailboxBytes = approval.NextV1.MaxBytes + v2.MaxBytes
	if digest, err := DeviceMailboxBudgetSplitDigest(f.scope, approval); err == nil || digest != "" {
		t.Fatal("physical v1 shrink received a Host policy digest")
	}
	approval.DecisionDigest = strings.Repeat("0", 64)
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return MigrateDeviceMailboxBrokerBudgetSplit(t.Context(), tx, f.scope, approval)
	}); !errors.Is(err, ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("shrinking below occupied charge = %v", err)
	}
	approval.NextV1 = approval.PreviousV1
	approval.MailboxBytes = approval.NextV1.MaxBytes + v2.MaxBytes
	finalizeTestSplitApproval(t, f.scope, &approval)
	rollback := errors.New("synthetic Host commit failure")
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		if err := MigrateDeviceMailboxBrokerBudgetSplit(t.Context(), tx, f.scope, approval); err != nil {
			return err
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatalf("Host rollback = %v", err)
	}
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		pinned, err := InspectDeviceMailboxBrokerBudget(t.Context(), tx, f.scope, approval.PreviousV1)
		if err != nil || !pinned {
			return errors.Join(ErrDeviceMailboxJournal, err)
		}
		_, _, exists, err := loadDeviceMailboxBrokerBudgetV2(t.Context(), tx, f.scope)
		if err != nil || exists {
			return errors.Join(ErrDeviceMailboxJournal, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceMailboxBudgetSplitDetectsV2ReservationCorruption(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	provisionTestDeviceBrokerBudget(t, f, nil)
	provisionTestDeviceBrokerSplit(t, &f)
	f.envelope.EnvelopeID = DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", f.now.UnixMilli()) + strings.Repeat("d", 40)
	f.envelope.ExpiresAt = f.now.Add(time.Hour)
	first := f.reserve(t, f.envelope, nil)
	if got := f.reserve(t, f.envelope, nil); got != first {
		t.Fatal("exact retry duplicated a v2 reservation")
	}
	if _, err := f.db.ExecContext(t.Context(), `UPDATE relay_device_mailbox_broker_slots_v2
		SET charged_bytes=charged_bytes+1 WHERE relay_id=? AND generation_id=?`,
		f.scope.RelayID, f.scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		_, err := InspectDeviceMailboxBrokerBudgetV2(t.Context(), tx, f.scope,
			*f.limits.DeviceBrokerV2Budget, f.limits.DeviceBrokerV2DecisionDigest)
		return err
	})
	if !errors.Is(err, ErrDeviceMailboxJournal) {
		t.Fatalf("corrupt v2 charge accepted: %v", err)
	}
	if got := f.reserve(t, f.envelope, ErrDeviceMailboxJournal); got != (DeviceMailboxRecord{}) {
		t.Fatalf("corrupt v2 retry returned %+v", got)
	}
}

func TestDeviceMailboxBudgetSplitRejectsLegacyPrefixCollision(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	provisionTestDeviceBrokerBudget(t, f, nil)
	id := DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", f.now.UnixMilli()) + strings.Repeat("e", 40)
	if _, err := f.db.ExecContext(t.Context(), `INSERT INTO relay_device_mailbox_broker_slots
		(relay_id,generation_id,sender_id,sender_device_id,envelope_id,charged_bytes)
		VALUES (?,?,?,?,?,?)`, f.scope.RelayID, f.scope.GenerationID,
		f.envelope.SenderID, f.envelope.SenderDeviceID, id, int64(20)); err != nil {
		t.Fatal(err)
	}
	stream, err := DeviceMailboxBrokerStreamV2ID(f.scope)
	if err != nil {
		t.Fatal(err)
	}
	v2 := DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 2, MaxBytes: 512,
		PayloadOverheadBytes: 10, MarkerBytes: 20}
	approval := DeviceMailboxBudgetSplitApproval{PreviousV1: *f.limits.DeviceBrokerBudget,
		NextV1: *f.limits.DeviceBrokerBudget, V2: v2,
		MailboxBytes: f.limits.DeviceBrokerBudget.MaxBytes + v2.MaxBytes}
	finalizeTestSplitApproval(t, f.scope, &approval)
	err = grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return MigrateDeviceMailboxBrokerBudgetSplit(t.Context(), tx, f.scope, approval)
	})
	if !errors.Is(err, ErrDeviceMailboxJournal) {
		t.Fatalf("legacy v1 ID was reclassified: %v", err)
	}
}

func TestDeviceMailboxBudgetSplitSchemaFiveRequiresStoppedF6Predecessor(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	provisionTestDeviceBrokerBudget(t, f, nil)
	stream, err := DeviceMailboxBrokerStreamV2ID(f.scope)
	if err != nil {
		t.Fatal(err)
	}
	v2 := DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 2, MaxBytes: 512,
		PayloadOverheadBytes: 10, MarkerBytes: 20}
	approval := DeviceMailboxBudgetSplitApproval{PreviousV1: *f.limits.DeviceBrokerBudget,
		NextV1: *f.limits.DeviceBrokerBudget, V2: v2,
		MailboxBytes: f.limits.DeviceBrokerBudget.MaxBytes + v2.MaxBytes}
	finalizeTestSplitApproval(t, f.scope, &approval)
	install := func() error {
		return grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			return InstallHostQualifiedDeviceMailboxBudgetSplit(t.Context(), tx, f.scope, approval)
		})
	}
	if err := install(); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("accepted schema 1 predecessor: %v", err)
	}
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		if err := InstallFriendDecisionHeadSchema(t.Context(), tx); err != nil {
			return err
		}
		if err := InstallFriendDecisionSuccessorPreKeySchema(t.Context(), tx); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `UPDATE relay_policy_schema SET version=4 WHERE id=1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := install(); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := f.db.QueryRowContext(t.Context(), `SELECT version FROM relay_policy_schema WHERE id=1`).Scan(&version); err != nil || version != 5 {
		t.Fatalf("split schema=%d: %v", version, err)
	}
	if err := install(); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("repeated schema upgrade: %v", err)
	}
}

func TestDeviceMailboxBudgetSplitDigestBindsLogicalAndPhysicalLimits(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	stream, err := DeviceMailboxBrokerStreamV2ID(f.scope)
	if err != nil {
		t.Fatal(err)
	}
	v2 := DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 2, MaxBytes: 512,
		PayloadOverheadBytes: 10, MarkerBytes: 20}
	a := DeviceMailboxBudgetSplitApproval{PreviousV1: *f.limits.DeviceBrokerBudget,
		NextV1: *f.limits.DeviceBrokerBudget, V2: v2,
		MailboxBytes: f.limits.DeviceBrokerBudget.MaxBytes + v2.MaxBytes}
	finalizeTestSplitApproval(t, f.scope, &a)
	original := a.DecisionDigest
	a.QueueMaxReservedBytes++
	changed, err := DeviceMailboxBudgetSplitDigest(f.scope, a)
	if err != nil || changed == original {
		t.Fatalf("logical capacity not committed: %s %v", changed, err)
	}
	provisionTestDeviceBrokerBudget(t, f, nil)
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return MigrateDeviceMailboxBrokerBudgetSplit(t.Context(), tx, f.scope, a)
	}); !errors.Is(err, ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("tampered signed limits accepted: %v", err)
	}
	a.QueueMaxRetainedReservations = a.NextV1.MaxRecords + a.V2.MaxRecords - 1
	if _, err := DeviceMailboxBudgetSplitDigest(f.scope, a); !errors.Is(err, ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("insufficient global ledger accepted: %v", err)
	}
}

func TestDeviceMailboxBudgetSplitDigestCrossPlatformVector(t *testing.T) {
	scope := FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	v1ID, err := DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	v2ID, err := DeviceMailboxBrokerStreamV2ID(scope)
	if err != nil {
		t.Fatal(err)
	}
	approved := DeviceMailboxBudgetSplitApproval{
		PreviousV1:   DeviceMailboxBrokerBudget{StreamID: v1ID, MaxRecords: 12, MaxBytes: 1200, PayloadOverheadBytes: 10, MarkerBytes: 8},
		NextV1:       DeviceMailboxBrokerBudget{StreamID: v1ID, MaxRecords: 12, MaxBytes: 1200, PayloadOverheadBytes: 10, MarkerBytes: 8},
		V2:           DeviceMailboxBrokerBudget{StreamID: v2ID, MaxRecords: 4, MaxBytes: 400, PayloadOverheadBytes: 10, MarkerBytes: 8},
		MailboxBytes: 1600, QueueMaxReservations: 10, QueueMaxRetainedReservations: 16,
		QueueMaxReservedBytes: 600, FirstContactBytes: 200, TotalStoreBytes: 1800,
	}
	got, err := DeviceMailboxBudgetSplitDigest(scope, approved)
	if err != nil || got != "4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38" {
		t.Fatalf("F7 cross-platform digest = %s, %v", got, err)
	}
}

func provisionTestDeviceBrokerBudget(t *testing.T, f deviceMailboxFixture, want error) {
	t.Helper()
	ctx := t.Context()
	err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		return ProvisionDeviceMailboxBrokerBudget(ctx, tx, f.scope, *f.limits.DeviceBrokerBudget)
	})
	if !errors.Is(err, want) {
		t.Fatalf("provision budget = %v, want %v", err, want)
	}
}

func provisionTestDeviceBrokerSplit(t *testing.T, f *deviceMailboxFixture) {
	t.Helper()
	stream, err := DeviceMailboxBrokerStreamV2ID(f.scope)
	if err != nil {
		t.Fatal(err)
	}
	v2 := DeviceMailboxBrokerBudget{StreamID: stream, MaxRecords: 8, MaxBytes: 4096,
		PayloadOverheadBytes: 10, MarkerBytes: 20}
	f.limits.DeviceBrokerV2Budget = &v2
	approved := DeviceMailboxBudgetSplitApproval{PreviousV1: *f.limits.DeviceBrokerBudget,
		NextV1: *f.limits.DeviceBrokerBudget, V2: v2,
		MailboxBytes: f.limits.DeviceBrokerBudget.MaxBytes + v2.MaxBytes}
	finalizeTestSplitApproval(t, f.scope, &approved)
	f.limits.DeviceBrokerV2DecisionDigest = approved.DecisionDigest
	if err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		return MigrateDeviceMailboxBrokerBudgetSplit(t.Context(), tx, f.scope, approved)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceMailboxBrokerBudgetChargesMaximumOfPacketAndMarker(t *testing.T) {
	for _, tc := range []struct {
		name       string
		first      int
		second     int
		budget     int64
		secondWant error
	}{
		{"marker dominates", 5, 5, 39, ErrDeviceMailboxFull},
		{"payload overhead dominates", 18, 18, 55, ErrDeviceMailboxFull},
		{"exact total fits", 5, 18, 48, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceBrokerBudgetFixture(t)
			f.limits.DeviceBrokerBudget.MaxBytes = tc.budget
			provisionTestDeviceBrokerBudget(t, f, nil)
			first := f.envelope
			first.Ciphertext = make([]byte, tc.first)
			expected := f.reserve(t, first, nil)
			if got := f.reserve(t, first, nil); got != expected {
				t.Fatal("identical reservation changed its metadata")
			}
			next := first
			next.EnvelopeID = "next"
			next.Ciphertext = make([]byte, tc.second)
			f.reserve(t, next, tc.secondWant)
			if tc.secondWant != nil {
				f.charges(t, 1, int64(tc.first))
				return
			}
			f.charges(t, 2, int64(tc.first+tc.second))
			next.EnvelopeID = "beyond-byte-budget"
			next.Ciphertext = []byte{1}
			f.reserve(t, next, ErrDeviceMailboxFull)
		})
	}
}

func TestDeviceMailboxBrokerBudgetRetainsSlotsAfterAckAndExpiry(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	f.limits.DeviceBrokerBudget.MaxRecords = 2
	provisionTestDeviceBrokerBudget(t, f, nil)
	broker := &deviceCleanupBroker{}
	f.envelope.Ciphertext = []byte("synthetic encrypted end-to-end receipt")
	row := cleanupTestPublish(t, f, broker, f.envelope)
	cleanupTestAcknowledge(t, f, row)
	reconcileCleanupTest(t, f, broker, 1, 1)
	cleanupTestAckRows(t, f, 1)

	if got := f.reserve(t, f.envelope, nil); got != row {
		t.Fatal("exact retry changed the acknowledged reservation or its sequence")
	}
	cleanupTestAcknowledge(t, f, row)
	cleanupTestAckRows(t, f, 1)
	conflict := f.envelope
	conflict.ExpiresAt = conflict.ExpiresAt.Add(time.Millisecond)
	f.reserve(t, conflict, ErrDeviceEnvelopeConflict)
	if broker.puts != 1 {
		t.Fatal("retry touched broker bytes")
	}

	f.now = row.ExpiresAt
	reconcileCleanupTest(t, f, broker, 1, 1)
	f.charges(t, 0, 0)
	cleanupTestAckRows(t, f, 0)
	expiredIdentity := f.envelope
	expiredIdentity.ExpiresAt = f.now.Add(time.Minute)
	f.reserve(t, expiredIdentity, ErrDeviceEnvelopeConflict)

	// The old ID fails with a free broker slot. A fresh ID can take that slot,
	// and exhaustion then follows the broker ledger despite idle mailbox slots.
	next := expiredIdentity
	next.EnvelopeID = "fresh"
	f.reserve(t, next, nil)
	third := next
	third.EnvelopeID = "beyond-record-budget"
	f.reserve(t, third, ErrDeviceMailboxFull)
	f.charges(t, 1, int64(len(next.Ciphertext)))
}

func TestDeviceMailboxBrokerBudgetRetainsByteChargeAfterExpiry(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	f.limits.DeviceBrokerBudget.MaxBytes = 40
	provisionTestDeviceBrokerBudget(t, f, nil)
	first := f.envelope
	first.Ciphertext = make([]byte, 18)
	f.reserve(t, first, nil)
	f.now = first.ExpiresAt
	reconcileCleanupTest(t, f, &deviceCleanupBroker{}, 1, 1)
	f.charges(t, 0, 0)

	// Even the smallest new payload needs 20 marker bytes. The expired
	// reservation still holds 28 bytes, despite there being free record slots.
	next := first
	next.EnvelopeID = "after-expired-budget-charge"
	next.ExpiresAt = f.now.Add(time.Minute)
	next.Ciphertext = []byte{1}
	f.reserve(t, next, ErrDeviceMailboxFull)
}

func TestDeviceMailboxBrokerBudgetRequiresProvisionedImmutablePolicy(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	f.reserve(t, f.envelope, ErrDeviceMailboxJournal)
	f.charges(t, 0, 0)
	provisionTestDeviceBrokerBudget(t, f, nil)
	first := f.reserve(t, f.envelope, nil)
	next := f.envelope
	next.EnvelopeID = "next"
	missing := f
	missing.limits.DeviceBrokerBudget = nil
	missing.reserve(t, f.envelope, ErrDeviceMailboxJournal)
	missing.reserve(t, next, ErrDeviceMailboxJournal)

	for _, tc := range []struct {
		name   string
		change func(*DeviceMailboxBrokerBudget)
	}{
		{"records", func(b *DeviceMailboxBrokerBudget) { b.MaxRecords++ }},
		{"bytes", func(b *DeviceMailboxBrokerBudget) { b.MaxBytes++ }},
		{"overhead", func(b *DeviceMailboxBrokerBudget) { b.PayloadOverheadBytes++ }},
		{"marker", func(b *DeviceMailboxBrokerBudget) { b.MarkerBytes++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := f
			policy := *f.limits.DeviceBrokerBudget
			tc.change(&policy)
			changed.limits.DeviceBrokerBudget = &policy
			provisionTestDeviceBrokerBudget(t, changed, ErrDeviceMailboxJournal)
			changed.reserve(t, f.envelope, ErrDeviceMailboxJournal)
			changed.reserve(t, next, ErrDeviceMailboxJournal)
		})
	}
	if got := f.reserve(t, f.envelope, nil); got != first {
		t.Fatal("policy mismatch changed the earlier reservation")
	}
	f.charges(t, 1, int64(len(f.envelope.Ciphertext)))
}

func TestDeviceMailboxBrokerBudgetRejectsLegacyRowsAndForeignStreams(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	legacy := f
	legacy.limits.DeviceBrokerBudget = nil
	first := legacy.reserve(t, f.envelope, nil)
	provisionTestDeviceBrokerBudget(t, f, ErrDeviceMailboxJournal)
	f.reserve(t, f.envelope, ErrDeviceMailboxJournal)
	if got := legacy.reserve(t, f.envelope, nil); got != first {
		t.Fatal("failed provisioning changed legacy behavior")
	}

	nextGeneration := f
	nextGeneration.scope.GenerationID = "generation-2"
	provisionTestDeviceBrokerBudget(t, nextGeneration, ErrDeviceEnvelopeUnavailable)
	nextGeneration.reserve(t, f.envelope, ErrDeviceEnvelopeUnavailable)
	nextGeneration.charges(t, 0, 0)
	stream, err := DeviceMailboxBrokerStreamID(nextGeneration.scope)
	if err != nil || stream == f.limits.DeviceBrokerBudget.StreamID {
		t.Fatalf("successor stream = %q, %v; want distinct scope-derived identity", stream, err)
	}
	budget := *f.limits.DeviceBrokerBudget
	budget.StreamID = stream
	nextGeneration.limits.DeviceBrokerBudget = &budget
	provisionTestDeviceBrokerBudget(t, nextGeneration, nil)
	nextGeneration.reserve(t, f.envelope, nil)
	legacy.charges(t, 1, int64(len(f.envelope.Ciphertext)))
	nextGeneration.charges(t, 1, int64(len(f.envelope.Ciphertext)))
}

func TestDeviceMailboxBrokerBudgetReservationAndLedgerRollbackTogether(t *testing.T) {
	f := newDeviceBrokerBudgetFixture(t)
	f.limits.DeviceBrokerBudget.MaxRecords = 1
	provisionTestDeviceBrokerBudget(t, f, nil)
	ctx := t.Context()
	abort := errors.New("fixture rolls back a slot and reservation")
	err := grantTxn(ctx, f.db, func(tx *sql.Tx) error {
		if _, err := ReserveDeviceEnvelope(ctx, tx, f.scope, f.now, f.limits, f.envelope); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatalf("fixture did not roll back a valid reservation: %v", err)
	}
	f.charges(t, 0, 0)
	f.read(t, f.envelope.DeviceEnvelopeAddress, ErrDeviceEnvelopeUnavailable)
	next := f.envelope
	next.EnvelopeID = "after-rollback"
	f.reserve(t, next, nil)
	f.reserve(t, f.envelope, ErrDeviceMailboxFull)
	f.charges(t, 1, int64(len(next.Ciphertext)))
}

func TestDeviceMailboxBrokerBudgetRejectsCorruptLiveSlotOnReopenAndRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit string
	}{
		{"missing slot", "DELETE FROM main.relay_device_mailbox_broker_slots"},
		{"different valid byte charge", "UPDATE main.relay_device_mailbox_broker_slots SET charged_bytes = charged_bytes + 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceBrokerBudgetFixture(t)
			provisionTestDeviceBrokerBudget(t, f, nil)
			row := cleanupTestPublish(t, f, &deviceCleanupBroker{}, f.envelope)
			provisionTestDeviceBrokerBudget(t, f, nil)
			if got := f.read(t, f.envelope.DeviceEnvelopeAddress, nil); got != row {
				t.Fatal("valid pinned reopen changed the addressed record")
			}

			edited, err := f.db.ExecContext(t.Context(), tc.edit+`
				WHERE relay_id = ? AND generation_id = ? AND sender_id = ? AND sender_device_id = ? AND envelope_id = ?`,
				f.scope.RelayID, f.scope.GenerationID, row.SenderID, row.SenderDeviceID, row.EnvelopeID)
			if err != nil {
				t.Fatal(err)
			}
			if count, err := edited.RowsAffected(); err != nil || count != 1 {
				t.Fatalf("fixture corruption touched %d rows, %v; want one live slot", count, err)
			}
			provisionTestDeviceBrokerBudget(t, f, ErrDeviceMailboxJournal)
			f.read(t, f.envelope.DeviceEnvelopeAddress, ErrDeviceMailboxJournal)
			f.charges(t, 1, row.CiphertextBytes)
		})
	}
}

func TestDeviceMailboxBrokerBudgetRejectsRetainedTotalsOnReopen(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		maxRecords, maxBytes int64
		retiredCharge        int64
	}{
		{"retained record total", 1, 80, 20},
		{"retained byte total", 2, 40, 21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceBrokerBudgetFixture(t)
			f.limits.DeviceBrokerBudget.MaxRecords = tc.maxRecords
			f.limits.DeviceBrokerBudget.MaxBytes = tc.maxBytes
			f.envelope.Ciphertext = []byte{1}
			provisionTestDeviceBrokerBudget(t, f, nil)
			row := f.reserve(t, f.envelope, nil)
			f.now = row.ExpiresAt
			reconcileCleanupTest(t, f, &deviceCleanupBroker{}, 1, 1)
			f.charges(t, 0, 0)
			provisionTestDeviceBrokerBudget(t, f, nil)

			// Both slots are syntactically valid and have no live mailbox
			// rows. Together they exceed only the specified pinned total.
			if _, err := f.db.ExecContext(t.Context(), `
				INSERT INTO main.relay_device_mailbox_broker_slots
					(relay_id, generation_id, sender_id, sender_device_id, envelope_id, charged_bytes)
				VALUES (?, ?, ?, ?, ?, ?)`,
				f.scope.RelayID, f.scope.GenerationID, row.SenderID, row.SenderDeviceID, "corrupt-retired-slot", tc.retiredCharge); err != nil {
				t.Fatal(err)
			}
			provisionTestDeviceBrokerBudget(t, f, ErrDeviceMailboxJournal)
			f.charges(t, 0, 0)
		})
	}
}
