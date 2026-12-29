package relaypolicy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func addressedFriendRequest(claim SignalPreKeyClaim, now time.Time) FriendRequestEnvelope {
	return FriendRequestEnvelope{
		RequesterID: claim.RequesterID, RequesterDeviceID: claim.RequesterDeviceID, RequesterGrantID: claim.RequesterGrantID,
		RecipientRosterHead: claim.RecipientRosterHead, RecipientID: claim.RecipientID, RecipientDeviceID: claim.RecipientDeviceID,
		RequestID: claim.RequestID, SenderSignalProof: `{"fixture":"sender proof"}`,
		QueueExpiresAt: now.Add(time.Minute), Ciphertext: []byte("synthetic addressed packet"),
	}
}

func TestOpaqueFriendIssueBasisRequiresPublishedAddressedRequest(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 8, f.now.Add(5*time.Minute))
	if claimed, err := f.claimAt(t, f.now, f.claim); err != nil || !claimed.Inserted {
		t.Fatalf("prekey claim: %+v, %v", claimed, err)
	}
	envelope := addressedFriendRequest(f.claim, f.now)
	envelope.SenderRoster = `{"fixture":"archived sender roster"}`
	envelope.SenderRosterVerifiedAtMS = f.now.UnixMilli()
	reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), envelope, nil)
	read := func(at time.Time, recipient string) (OpaqueFriendIssueBasis, error) {
		t.Helper()
		tx, err := f.db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return ReadOpaqueFriendIssueBasis(t.Context(), tx, f.scope, at,
			envelope.RequesterID, envelope.RequestID, recipient)
	}
	if _, err := read(f.now, envelope.RecipientID); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("unpublished request issued capability: %v", err)
	}
	broker := &publicationTestBroker{}
	if _, err := PublishReservedFriendRequest(t.Context(), f.db, broker, f.scope,
		func() time.Time { return f.now }, envelope); err != nil {
		t.Fatal(err)
	}
	basis, err := read(f.now, envelope.RecipientID)
	if err != nil || basis.RequesterID != envelope.RequesterID ||
		basis.RequesterDeviceID != envelope.RequesterDeviceID ||
		basis.RequesterGrantID != envelope.RequesterGrantID ||
		basis.RecipientID != envelope.RecipientID ||
		basis.RecipientDeviceID != envelope.RecipientDeviceID ||
		basis.RecipientGrantID != f.issue.IssuerGrantID || !basis.ExpiresAt.After(f.now) {
		t.Fatalf("wrong issued basis: %+v, %v", basis, err)
	}
	if _, err := read(f.now, strings.Repeat("d", 64)); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("wrong recipient issued capability: %v", err)
	}
	if _, err := read(basis.ExpiresAt, envelope.RecipientID); !errors.Is(err, ErrOpaqueFriendDenied) {
		t.Fatalf("expired request issued capability: %v", err)
	}
}

func TestRelayFriendRequestAddressRequiresClaimAndBindsRetries(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	if _, err := f.db.ExecContext(t.Context(), `DROP TABLE main.relay_friend_request_sender_rosters`); err != nil {
		t.Fatal(err)
	}
	envelope := addressedFriendRequest(f.claim, f.now)
	f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 8, f.now.Add(5*time.Minute))
	reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), envelope, ErrFriendCodeUnavailable)
	if claimed, err := f.claimAt(t, f.now, f.claim); err != nil || !claimed.Inserted {
		t.Fatalf("claim inserted=%t, %v", claimed.Inserted, err)
	}
	sibling := envelope
	sibling.RecipientDeviceID = strings.Repeat("a", 64)
	reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), sibling, ErrFriendCodeUnavailable)
	qualified := envelope
	qualified.SenderRoster = `{"fixture":"new roster evidence"}`
	qualified.SenderRosterVerifiedAtMS = f.now.UnixMilli()
	reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), qualified, ErrFriendRequestJournal)
	expectFriendRequestCharges(t, f.db, 0, 0, 0)
	if result := reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), envelope, nil); result.Duplicate {
		t.Fatal("first reservation was a duplicate")
	}
	if _, err := f.db.ExecContext(t.Context(), grantsSchema); err != nil {
		t.Fatal(err)
	}
	if result := reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), qualified, nil); !result.Duplicate {
		t.Fatal("exact retry did not match the legacy reservation")
	}
	changed := envelope
	changed.SenderSignalProof = `{"fixture":"replacement sender proof"}`
	unaddressed := envelope
	unaddressed.RecipientDeviceID, unaddressed.SenderSignalProof = "", ""
	for _, input := range []FriendRequestEnvelope{changed, unaddressed} {
		reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), input, ErrFriendRequestConflict)
	}
	clock := func() time.Time { return f.now }
	broker := &publicationTestBroker{}
	if _, err := PublishReservedFriendRequest(t.Context(), f.db, broker, f.scope, clock, changed); !errors.Is(err, ErrFriendRequestConflict) {
		t.Fatalf("publication changed the address metadata: %v", err)
	}
	if broker.puts != 0 || broker.lookups != 0 {
		t.Fatal("mismatched publication accessed the broker")
	}
	if sequence, err := PublishReservedFriendRequest(t.Context(), f.db, broker, f.scope, clock, qualified); err != nil || sequence != 41 {
		t.Fatalf("legacy publication: sequence=%d, %v", sequence, err)
	}
	var retained int
	if err := f.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM main.relay_friend_request_sender_rosters`).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("legacy retry created a roster snapshot: count=%d, %v", retained, err)
	}
}

func TestRelayFriendRequestAddressScopesDiscoveryAndDelivery(t *testing.T) {
	f := newSignalPreKeyClaimFixture(t)
	f.publish(t, f.claim.RecipientDeviceID, f.claim.RecipientRosterHead, 8, f.now.Add(5*time.Minute))
	if claimed, err := f.claimAt(t, f.now, f.claim); err != nil || !claimed.Inserted {
		t.Fatalf("claim inserted=%t, %v", claimed.Inserted, err)
	}
	envelope := addressedFriendRequest(f.claim, f.now)
	envelope.SenderRoster = `{"fixture":"archived roster"}`
	envelope.SenderRosterVerifiedAtMS = f.now.UnixMilli()
	for _, invalid := range []string{"", "[]", `{"fixture":"` + strings.Repeat("x", 8192) + `"}`} {
		changed := envelope
		changed.SenderRoster = invalid
		reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), changed, ErrFriendCodeUnavailable)
	}
	admitted := reserveTestFriendRequest(t, f.db, f.scope, f.now, f.claim.FriendCode, publicationTestQueue(), envelope, nil)
	retryAt := f.now.Add(time.Second)
	retry := envelope
	retry.SenderRosterVerifiedAtMS = retryAt.UnixMilli()
	if result := reserveTestFriendRequest(t, f.db, f.scope, retryAt, f.claim.FriendCode, publicationTestQueue(), retry, nil); !result.Duplicate {
		t.Fatal("later retry did not match")
	}
	target := FriendRequestDeliveryTarget{RequesterID: envelope.RequesterID, RequestID: envelope.RequestID,
		RecipientID: envelope.RecipientID, RecipientDeviceID: envelope.RecipientDeviceID, RequireAddress: true}
	clock := func() time.Time { return f.now }
	lookup := func(target FriendRequestDeliveryTarget, grant string,
		wantAddress FriendRequestAddress, wantExpiry time.Time, wantErr error) {
		t.Helper()
		err := grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
			address, expiry, err := ReadPublishedFriendRequestAddress(t.Context(), tx, f.scope, f.now, target, grant)
			if address != wantAddress || !expiry.Equal(wantExpiry) {
				t.Fatalf("address matched=%t, expiry=%v; want expiry %v", address == wantAddress, expiry, wantExpiry)
			}
			return err
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("metadata error = %v, want %v", err, wantErr)
		}
	}
	lookup(target, f.issue.IssuerGrantID, FriendRequestAddress{}, time.Time{}, ErrFriendRequestNotPublished)
	broker := &publicationTestBroker{}
	for _, value := range []string{"", `{"fixture":"different roster"}`} {
		conflict := retry
		conflict.SenderRoster = value
		if value == "" {
			conflict.SenderRosterVerifiedAtMS = 0
		}
		reserveTestFriendRequest(t, f.db, f.scope, retryAt, f.claim.FriendCode, publicationTestQueue(), conflict, ErrFriendRequestConflict)
		if _, err := PublishReservedFriendRequest(t.Context(), f.db, broker, f.scope, clock, conflict); !errors.Is(err, ErrFriendRequestConflict) {
			t.Fatalf("publication accepted changed roster evidence: %v", err)
		}
	}
	if broker.puts != 0 || broker.lookups != 0 {
		t.Fatal("mismatched publication accessed the broker")
	}
	sequence, err := PublishReservedFriendRequest(t.Context(), f.db, broker, f.scope, func() time.Time { return retryAt }, retry)
	if err != nil || sequence != 41 {
		t.Fatalf("publish: sequence=%d, %v", sequence, err)
	}
	sibling := target
	sibling.RecipientDeviceID = strings.Repeat("a", 64)
	lookup(sibling, f.issue.IssuerGrantID, FriendRequestAddress{}, time.Time{}, ErrFriendRequestDeliveryDenied)
	lookup(target, "different-grant", FriendRequestAddress{}, time.Time{}, ErrFriendRequestDeliveryDenied)
	lookup(target, f.issue.IssuerGrantID, envelope.address(), admitted.ExpiresAt, nil)

	err = grantTxn(t.Context(), f.db, func(tx *sql.Tx) error {
		for _, device := range []string{"", sibling.RecipientDeviceID, target.RecipientDeviceID} {
			var items []FriendRequestInboxItem
			var next *FriendRequestInboxKey
			var err error
			if device == "" {
				items, next, err = ListPublishedFriendRequests(t.Context(), tx, f.scope, f.now, target.RecipientID,
					f.issue.IssuerGrantID, FriendRequestInboxKey{})
			} else {
				items, next, err = ListPublishedFriendRequestsForDevice(t.Context(), tx, f.scope, f.now, target.RecipientID,
					device, f.issue.IssuerGrantID, FriendRequestInboxKey{})
			}
			if err != nil || next != nil || len(items) > 1 {
				t.Fatalf("list got %v, %v, %v", items, next, err)
			}
			if device != target.RecipientDeviceID && len(items) != 0 {
				t.Fatal("non-target discovery exposed a request")
			}
			if device == target.RecipientDeviceID && (len(items) != 1 || items[0].RequestID != target.RequestID) {
				t.Fatalf("target device omitted its request: %v", items)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	reader := &deliveryTestReader{t: t, key: broker.key, bound: int64(len(envelope.Ciphertext)),
		request: FriendRequestBrokerDelivery{Sequence: sequence, Ciphertext: envelope.Ciphertext, ExpiresAt: admitted.ExpiresAt}}
	gate := &deliveryTestGate{scope: f.scope, device: sibling.RecipientDeviceID, holdFor: time.Second,
		authority: FriendRequestRecipientAuthority{GrantID: f.issue.IssuerGrantID, ExpiresAt: f.now.Add(time.Hour)}}
	sent := 0
	send := func(_ context.Context, ciphertext []byte, expires time.Time) error {
		sent++
		if !bytes.Equal(ciphertext, envelope.Ciphertext) || !expires.Equal(admitted.ExpiresAt) {
			t.Fatal("delivered bytes differ from published reservation")
		}
		return nil
	}
	if err := DispatchPublishedFriendRequest(t.Context(), f.db, reader, gate, f.scope, clock, sibling, send); !errors.Is(err, ErrFriendRequestDeliveryDenied) || reader.calls != 0 || sent != 0 {
		t.Fatalf("same-profile sibling accessed the broker: %v, calls=%d, sent=%d", err, reader.calls, sent)
	}
	gate.device = target.RecipientDeviceID
	if err := DispatchPublishedFriendRequest(t.Context(), f.db, reader, gate, f.scope, clock, target, send); err != nil || reader.calls != 1 || sent != 1 {
		t.Fatalf("target fetch: %v, calls=%d, sent=%d", err, reader.calls, sent)
	}
	reader.before = func(ctx context.Context) error {
		_, err := f.db.ExecContext(ctx, `UPDATE main.relay_friend_request_addresses SET sender_signal_proof=?`,
			`{"fixture":"changed proof during read"}`)
		return err
	}
	if err := DispatchPublishedFriendRequest(t.Context(), f.db, reader, gate, f.scope, clock, target, send); !errors.Is(err, ErrFriendRequestJournal) ||
		reader.calls != 2 || sent != 1 {
		t.Fatalf("address changed during broker read: %v, calls=%d, sent=%d", err, reader.calls, sent)
	}
}
