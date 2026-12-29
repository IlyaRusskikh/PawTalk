package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"pawtalk/server/internal/relaypolicy"
)

func TestClosureControlRouteRequiresExactRevokedConsentEpoch(t *testing.T) {
	publisher, terms, _, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	first, second := terms.route.First, terms.route.Second
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	key := relaypolicy.FriendRequestInboxKey{RequesterID: first.Device.ProfileID, RequestID: strings.Repeat("d", 64)}
	// This issued offer is the durable predecessor of the accepted consent.
	_, err = publisher.gate.change(ctx, strings.Repeat("c", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := insertRelayDirectConsentOffer(ctx, tx, relayDirectConsentOffer{Key: key, Terms: terms, Digest: digest}, 4)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	mailbox := relayDeviceMailbox{gate: publisher.gate, directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits}}
	if err := mailbox.closureControlHTTP(ctx, nil, relayMailboxHTTPRequest{op: "pendingClosureControl"}, "", [32]byte{1}, nil); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("stock control lane activated before Client qualification: %v", err)
	}
	address := directRoutePairAddresses(first.Device, second.Device)[0]
	assertDenied := func(label string, address relaypolicy.DeviceEnvelopeAddress, wanted string) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		if _, err := closureControlRoute(ctx, tx, mailbox, address, wanted, fixture.now); !errors.Is(err, errRelayDirectRouteDenied) {
			t.Fatalf("%s: %v", label, err)
		}
	}
	assertDenied("before acceptance", address, digest)
	for _, actor := range []relayDirectRoutePairParticipant{first, second} {
		if _, err := publisher.confirm(ctx, terms, actor.Device, directConsentTestActor(actor)); err != nil {
			t.Fatal(err)
		}
	}
	assertDenied("ordinary active route", address, digest)
	if err := publisher.invalidate(ctx, terms.pair(), terms.fence, strings.Repeat("e", 64), directConsentTestActor(first)); err != nil {
		t.Fatal(err)
	}
	if err := publisher.gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error { return ensureRelayClosureControl(ctx, tx) }, nil); err != nil {
		t.Fatalf("control-only table changed Host authority: %v", err)
	}
	tx := fixture.tx(t)
	window, err := closureControlRoute(ctx, tx, mailbox, address, digest, fixture.now)
	if err != nil || window.SenderGrantID != first.GrantID || window.RecipientGrantID != second.GrantID || window.Revision != 2 {
		t.Fatalf("revoked exact route: %+v %v", window, err)
	}
	if _, err := authorizeStoredRelayDirectRoute(ctx, tx, fixture.scope, address, fixture.now); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("ordinary message/attachment route reopened: %v", err)
	}
	ordinaryAuthorize := authorizeConsentManagedRelayDirectRouteForStore(publisher.limits.policy, fixture.store)
	if _, err := ordinaryAuthorize(ctx, tx, fixture.scope, address, fixture.now); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("consent-managed message/attachment route reopened: %v", err)
	}
	if err := ensureRelayClosureControl(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := ensureRelayDeviceMailbox(ctx, tx); err != nil {
		t.Fatal(err)
	}
	// An immutable ticket consumes this direction and epoch. Its ciphertext
	// lives only in the control table, never in the ordinary DM mailbox.
	insert := func(ticket string) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_closure_control
			(relay_id,generation_id,sender_id,sender_device_id,recipient_id,recipient_device_id,consent_digest,ticket,
			 sender_grant_id,recipient_grant_id,expires_at_ms,ciphertext,ciphertext_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			fixture.scope.RelayID, fixture.scope.GenerationID, address.SenderID, address.SenderDeviceID, address.RecipientID, address.RecipientDeviceID,
			digest, ticket, window.SenderGrantID, window.RecipientGrantID, fixture.now.Add(relayClosureControlMaxTTL).UnixMilli(), []byte{1, 2, 3}, strings.Repeat("1", 64))
		return err
	}
	if err := insert(strings.Repeat("2", 64)); err != nil {
		t.Fatal(err)
	}
	if err := insert(strings.Repeat("3", 64)); err == nil {
		t.Fatal("second ticket consumed the same ordered pair and consent epoch")
	}
	var ordinary int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_device_mailbox`).Scan(&ordinary); err != nil || ordinary != 0 {
		t.Fatalf("control packet entered ordinary mailbox: %d %v", ordinary, err)
	}
	_ = tx.Rollback()
	assertDenied("wrong digest", address, strings.Repeat("f", 64))
	wrong := address
	wrong.RecipientDeviceID = strings.Repeat("a", 64)
	assertDenied("wrong device", wrong, digest)
	// Reopened consent invalidates the old epoch even if the historical offer survives.
	if _, err := fixture.store.db.ExecContext(ctx, `UPDATE main.relay_direct_route_consent SET fence=fence+1`); err != nil {
		t.Fatal(err)
	}
	assertDenied("newer epoch", address, digest)
}
