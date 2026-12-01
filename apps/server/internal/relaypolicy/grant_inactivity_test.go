package relaypolicy

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRelayInactivityChecksOnlyNewResourceReservations(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	ctx := t.Context()
	limited := errors.New("fixture refuses fresh Relay authority")
	begin := func(sender, recipient string) (CheckNewGrantWork, *int) {
		t.Helper()
		calls := 0
		return func(first, second string) error {
			t.Helper()
			calls++
			if first != sender || second != recipient {
				t.Fatalf("new work examined grants %q/%q; want %q/%q", first, second, sender, recipient)
			}
			return limited
		}, &calls
	}
	verifyNewAndRetry := func(check CheckNewGrantWork, calls *int, effect func(*sql.Tx, CheckNewGrantWork) error) {
		t.Helper()
		run := func(guard CheckNewGrantWork) error {
			return grantTxn(ctx, f.db, func(tx *sql.Tx) error { return effect(tx, guard) })
		}
		if err := run(check); !errors.Is(err, limited) || *calls != 1 {
			t.Fatalf("new resource crossed its limit: %d calls, %v", *calls, err)
		}
		if err := run(nil); err != nil {
			t.Fatalf("permitted first allocation did not succeed: %v", err)
		}
		if err := run(check); err != nil || *calls != 1 {
			t.Fatalf("existing exact reservation was checked as new: %d calls, %v", *calls, err)
		}
	}
	sender, recipient := f.claim.RequesterGrantID, f.issue.IssuerGrantID
	first := f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 1, f.now.Add(time.Minute))
	check, calls := begin(sender, recipient)
	verifyNewAndRetry(check, calls, func(tx *sql.Tx, guard CheckNewGrantWork) error {
		claim, err := ClaimSignalPreKeyChecked(ctx, tx, f.scope, f.now, f.claim, guard)
		if err == nil && claim.Publication != first {
			t.Fatalf("ordinary claim allocated a different resource: %+v", claim)
		}
		return err
	})
	request := addressedFriendRequest(f.claim, f.now)
	limits := publicationTestQueue()
	limits.MaxReservations, limits.MaxReservedBytes = 2, 256
	check, calls = begin(sender, recipient)
	verifyNewAndRetry(check, calls, func(tx *sql.Tx, guard CheckNewGrantWork) error {
		_, err := ReserveFriendRequestChecked(ctx, tx, f.scope, f.now, f.claim.FriendCode, limits, request, guard)
		return err
	})
	expectFriendRequestCharges(t, f.db, 1, 1, int64(len(request.Ciphertext)))
	broker := &deviceCleanupBroker{unsettled: make(map[string]bool)}
	if _, err := PublishReservedFriendRequest(ctx, f.db, broker, f.scope, func() time.Time { return f.now }, request); err != nil {
		t.Fatal(err)
	}
	key := FriendRequestInboxKey{RequesterID: request.RequesterID, RequestID: request.RequestID}
	deadline := acknowledgeSettlement(t, f, FriendRequestDeliveryTarget{RequesterID: key.RequesterID, RequestID: key.RequestID,
		RecipientID: request.RecipientID, RecipientDeviceID: request.RecipientDeviceID, RequireAddress: true},
		recipient, sha256.Sum256(request.Ciphertext), nil)
	check, calls = begin(recipient, sender)
	verifyNewAndRetry(check, calls, func(tx *sql.Tx, guard CheckNewGrantWork) error {
		_, _, err := ReserveFriendResolutionChecked(ctx, tx, f.scope, f.now, key, limits, deadline, []byte("response"), guard)
		return err
	})
	consent := ConsentSignalPreKeyClaim{ConsentDigest: strings.Repeat("a", 64), AttemptID: strings.Repeat("b", 64),
		RequesterID: f.claim.RequesterID, RequesterDeviceID: f.claim.RequesterDeviceID, RequesterGrantID: sender,
		RequesterRosterHead: strings.Repeat("a", 64), RecipientID: f.claim.RecipientID, RecipientDeviceID: f.claim.RecipientDeviceID,
		RecipientGrantID: recipient, RecipientRosterHead: f.claim.RecipientRosterHead, ConsentExpiresAtMS: f.now.Add(5 * time.Minute).UnixMilli()}
	second := f.publish(t, consent.RecipientDeviceID, consent.RecipientRosterHead, 2, f.now.Add(2*time.Minute))
	check, calls = begin(sender, recipient)
	verifyNewAndRetry(check, calls, func(tx *sql.Tx, guard CheckNewGrantWork) error {
		claim, err := ClaimConsentSignalPreKeyChecked(ctx, tx, f.scope, f.now, consent, guard)
		if err == nil && claim.Publication != second {
			t.Fatalf("consent claim allocated a different resource: %+v", claim)
		}
		return err
	})
	own := consent
	own.ConsentDigest, own.AttemptID = strings.Repeat("c", 64), strings.Repeat("d", 64)
	own.RequesterID, own.RequesterGrantID, own.RequesterRosterHead = own.RecipientID, own.RecipientGrantID, own.RecipientRosterHead
	third := f.publish(t, own.RecipientDeviceID, own.RecipientRosterHead, 3, f.now.Add(3*time.Minute))
	check, calls = begin(recipient, recipient)
	verifyNewAndRetry(check, calls, func(tx *sql.Tx, guard CheckNewGrantWork) error {
		claim, err := ClaimOwnDeviceSignalPreKeyChecked(ctx, tx, f.scope, f.now, own, guard)
		if err == nil && claim.Publication != third {
			t.Fatalf("own device claim allocated a different resource: %+v", claim)
		}
		return err
	})
	if _, err := f.db.ExecContext(ctx, `INSERT INTO main.relay_server_authority VALUES(1,?,?,1,'fixture','fixture')`,
		f.scope.RelayID, f.scope.GenerationID); err != nil {
		t.Fatal(err)
	}
	attachmentLimits := AttachmentLimits{MaxAttachmentBytes: 16, MaxReservedBytes: 32, MaxReservations: 2,
		MaxRetainedReservations: 3, MaxSenderReservedBytes: 32, MaxSenderReservations: 2, MaxSenderRetained: 3, MaxTTL: time.Hour}
	object := AttachmentRequest{RequestID: [32]byte{1}, Address: DeviceEnvelopeAddress{DeviceEnvelopeKey: DeviceEnvelopeKey{
		SenderID: request.RequesterID, SenderDeviceID: request.RequesterDeviceID, EnvelopeID: "message"},
		RecipientID: request.RecipientID, RecipientDeviceID: request.RecipientDeviceID},
		SenderGrantID: sender, RecipientGrantID: recipient, RouteRevision: 1, ExpiresAt: f.now.Add(time.Minute),
		CiphertextBytes: 7, CiphertextDigest: sha256.Sum256([]byte("fixture"))}
	check, calls = begin(sender, recipient)
	verifyNewAndRetry(check, calls, func(tx *sql.Tx, guard CheckNewGrantWork) error {
		record, err := ReserveAttachmentChecked(ctx, tx, f.scope, f.now, attachmentLimits, [32]byte{2}, object, guard)
		if err == nil && record.ID != ([32]byte{2}) {
			t.Fatalf("attachment retry did not retain its reserved object: %+v", record)
		}
		return err
	})
}
