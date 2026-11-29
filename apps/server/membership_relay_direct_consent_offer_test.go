package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func testDirectConsentOffer(t *testing.T, publisher relayDirectConsentPublisher, terms relayDirectConsentTerms) relayDirectConsentOffer {
	t.Helper()
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	return relayDirectConsentOffer{Key: relaypolicy.FriendRequestInboxKey{
		RequesterID: terms.route.First.Device.ProfileID, RequestID: strings.Repeat("e", 64),
	}, Terms: terms, Digest: digest}
}

func changeTestDirectConsentOffer(t *testing.T, publisher relayDirectConsentPublisher, fixture *relayDirectRouteTestFixture,
	offer relayDirectConsentOffer, operation string) {
	t.Helper()
	_, err := publisher.gate.change(t.Context(), operation, func(ctx context.Context, tx *sql.Tx) error {
		changed, err := storeRelayDirectConsentOffer(ctx, tx, offer.Key, offer.Terms, offer.Digest, 1, fixture.now)
		if err == nil && !changed {
			t.Fatal("expected storage change")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRelayDirectConsentOfferUsesExactScopeAndOriginWithExplicitCapacity(t *testing.T) {
	publisher, terms, _, fixture := newDirectConsentPublisherFixture(t)
	offer := testDirectConsentOffer(t, publisher, terms)
	ctx := t.Context()
	tx := fixture.tx(t)
	defer tx.Rollback()
	authority := publisher.gate.authority
	initial, err := authority.authorityDigest(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelayDirectConsentOffer(ctx, tx, fixture.scope, offer.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("absent optional offer: %v", err)
	}
	if _, err := tx.ExecContext(ctx, relayDirectConsentOfferSchema); err != nil {
		t.Fatal(err)
	}
	if empty, err := authority.authorityDigest(ctx, tx); err != nil || empty != initial {
		t.Fatalf("empty offer ledger changed the pre-feature head: %s, %v", empty, err)
	}
	store := func(candidate relayDirectConsentOffer, capacity int, wantChanged bool, wantErr error) {
		t.Helper()
		changed, err := storeRelayDirectConsentOffer(ctx, tx, candidate.Key, candidate.Terms, candidate.Digest, capacity, fixture.now)
		if changed != wantChanged || !errors.Is(err, wantErr) {
			t.Fatalf("changed=%t, error=%v; want %t, %v", changed, err, wantChanged, wantErr)
		}
	}
	store(offer, 0, false, errRelayDirectRouteDenied)
	store(offer, 1, true, nil)
	store(offer, 1, false, nil)
	if needed, err := countRelayConsentOfferHeadroom(ctx, tx, fixture.scope); err != nil || needed != 3 {
		t.Fatalf("pending offer did not reserve both permissions and the consent record: %d, %v", needed, err)
	}
	other := offer
	other.Key.RequestID = strings.Repeat("c", 64)
	other.Digest = strings.Repeat("d", 64)
	store(other, 1, false, errRelayDirectRouteDenied)
	store(other, 2, false, errRelayDirectRouteDenied)
	other = offer
	other.Terms.route.Scope.GenerationID = strings.Repeat("f", 64)
	store(other, 1, false, errRelayDirectRouteDenied)
	if _, err := loadRelayDirectConsentOfferByDigest(ctx, tx, other.Terms.route.Scope, offer.Digest); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("offer visible in a different generation: %v", err)
	}
	other = offer
	other.Key.RequesterID = terms.route.Second.Device.ProfileID
	if _, err := loadRelayDirectConsentOffer(ctx, tx, fixture.scope, other.Key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("offer visible under a different origin: %v", err)
	}
	if loaded, err := loadRelayDirectConsentOfferByDigest(ctx, tx, fixture.scope, offer.Digest); err != nil || loaded != offer {
		t.Fatalf("digest lookup changed offer: %+v, %v", loaded, err)
	}
	if written, err := authority.authorityDigest(ctx, tx); err != nil || written == initial {
		t.Fatalf("used offer ledger did not change the head: %s, %v", written, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	tx = fixture.tx(t)
	defer tx.Rollback()
	if _, err := loadRelayDirectConsentOfferByDigest(ctx, tx, fixture.scope, offer.Digest); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("rolled-back write survived: %v", err)
	}
}

func TestRelayDirectConsentOfferReplacesExpiredPendingAndResetsWithGeneration(t *testing.T) {
	publisher, terms, _, fixture := newDirectConsentPublisherFixture(t)
	offer := testDirectConsentOffer(t, publisher, terms)
	ctx := t.Context()
	changeTestDirectConsentOffer(t, publisher, fixture, offer, strings.Repeat("1", 64))
	confirmFirst := directConsentTestActor(terms.route.First)
	confirmSecond := directConsentTestActor(terms.route.Second)
	if committed, err := publisher.confirm(ctx, offer.Terms, terms.route.First.Device, confirmFirst); err != nil || committed {
		t.Fatalf("first half returned committed=%t, err=%v", committed, err)
	}
	fixture.now = time.UnixMilli(terms.challengeExpires)
	terms.challengeExpires = fixture.now.Add(time.Second).UnixMilli()
	newChallenge := strings.Repeat("2", 64)
	changed := testDirectConsentOffer(t, publisher, terms)
	reject := func(candidate relayDirectConsentOffer) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		if result, err := storeRelayDirectConsentOffer(ctx, tx, offer.Key, candidate.Terms, candidate.Digest, 1,
			fixture.now); result || !errors.Is(err, errRelayDirectRouteDenied) {
			t.Fatalf("replacement accepted: changed=%t, err=%v", result, err)
		}
	}
	reject(changed) // The expired challenge may never be renewed.
	terms.challenge = newChallenge
	changed = testDirectConsentOffer(t, publisher, terms)
	wrongFence := changed
	wrongFence.Terms.fence++
	reject(wrongFence)
	wrongRevisions := changed
	wrongRevisions.Terms.route.ExpectedRevisions[0]++
	reject(wrongRevisions)
	changeTestDirectConsentOffer(t, publisher, fixture, changed, strings.Repeat("2", 64))
	if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := loadRelayDirectConsentOfferByDigest(ctx, tx, fixture.scope, offer.Digest); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("expired replaced digest remains addressable: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if committed, err := publisher.confirm(ctx, changed.Terms, terms.route.First.Device, confirmFirst); err != nil || committed {
		t.Fatalf("first new half returned committed=%t, err=%v", committed, err)
	}
	if committed, err := publisher.confirm(ctx, changed.Terms, terms.route.Second.Device, confirmSecond); err != nil || !committed {
		t.Fatalf("second new half returned committed=%t, err=%v", committed, err)
	}
	fixture.now = time.UnixMilli(changed.Terms.challengeExpires)
	terms.challenge = strings.Repeat("3", 64)
	terms.challengeExpires = fixture.now.Add(time.Second).UnixMilli()
	reject(testDirectConsentOffer(t, publisher, terms))
	if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		loaded, err := loadRelayDirectConsentOffer(ctx, tx, fixture.scope, offer.Key)
		if err != nil || loaded != changed {
			t.Fatalf("active offer lost after challenge expiry: %+v, %v", loaded, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	next := publisher.gate.authority
	next.scope.GenerationID = strings.Repeat("f", 64)
	approved, err := planRelayGenesis(ctx, next.scope, strings.Repeat("9", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := next.resetGeneration(ctx, fixture.scope, approved); err != nil {
		t.Fatal(err)
	}
	tx := fixture.tx(t)
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_direct_consent_offers`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("old offer data survived generation reset: count=%d, error=%v", count, err)
	}
}
