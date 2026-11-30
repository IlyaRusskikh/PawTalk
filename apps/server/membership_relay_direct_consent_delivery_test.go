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

func TestConsentManagedRelayRouteStopsOnRosterChange(t *testing.T) {
	publisher, terms, _, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	pair := terms.pair()
	addresses := directRoutePairAddresses(pair.first, pair.second)
	authorize := authorizeConsentManagedRelayDirectRoute(publisher.limits.policy)
	check := func(resolve authorizeRelayDirectRoute, want bool) {
		t.Helper()
		err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			for i, address := range addresses {
				window, err := resolve(ctx, tx, pair.scope, address, fixture.now)
				if !want {
					if !errors.Is(err, errRelayDirectRouteDenied) || window != (relayDirectRouteWindow{}) {
						t.Fatalf("direction %d returned authority (%+v, %v)", i, window, err)
					}
					continue
				}
				if err != nil || window.Revision != 1 ||
					!window.ExpiresAt.Equal(time.UnixMilli(terms.route.ExpiresAtMS)) {
					t.Fatalf("direction %d lost live consent: (%+v, %v)", i, window, err)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	offer := testDirectConsentOffer(t, publisher, terms)
	if _, err := publisher.gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := storeRelayDirectConsentOffer(ctx, tx, offer.Key, terms, offer.Digest, 2, fixture.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	first, second := terms.route.First, terms.route.Second
	if active, err := publisher.confirmAuthenticated(ctx, terms, directConsentTestActor(first)); err != nil || active {
		t.Fatalf("single confirmation: (%t, %v)", active, err)
	}
	check(authorize, false)
	if active, err := publisher.confirmAuthenticated(ctx, terms, directConsentTestActor(second)); err != nil || !active {
		t.Fatalf("bilateral confirmation: (%t, %v)", active, err)
	}
	check(authorize, true)
	check(authorizeConsentManagedRelayDirectRoute(strings.Repeat("f", 64)), false)

	updated := newTestMemberSigner(71)
	updatedProfile := fixture.permission.SenderID
	if _, err := publisher.gate.change(ctx, strings.Repeat("f", 64), func(ctx context.Context, tx *sql.Tx) error {
		previous, err := loadRelayRoster(ctx, tx, pair.scope, updatedProfile)
		if err != nil {
			return err
		}
		next := signTestRelayRoster(t, updated.root, updated.device, previous.verifiedRelayRoster, fixture.now)
		_, err = observeRelayRoster(ctx, tx, pair.scope, updatedProfile, fixture.now, 15*time.Minute, 4, next,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil {
			return err
		}
		// Confirm that ordinary device membership still succeeds. The
		// delivery denial below must therefore come from the consent heads.
		_, err = directRouteRosterDeadline(ctx, tx, pair.scope, addresses[0], fixture.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	check(authorize, false)
	check(authorizeStoredRelayDirectRoute, true)
}
