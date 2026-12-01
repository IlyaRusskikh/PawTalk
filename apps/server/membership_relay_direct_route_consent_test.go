package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type directConsentHostFixture struct {
	confirmed    relayHostAuthorityHead
	prepared     relayHostAuthorityHead
	transitions  int
	failFinalize bool
	afterPrepare func()
}

func newDirectConsentPublisherFixture(t *testing.T, scopes ...relaypolicy.FriendCodeScope) (relayDirectConsentPublisher, relayDirectConsentTerms, *directConsentHostFixture, *relayDirectRouteTestFixture) {
	t.Helper()
	ctx := t.Context()
	fixture := newRelayDirectRouteTestFixture(t, scopes...)
	route := testDirectRoutePairConsent(t, fixture)
	if route.First.Device.ProfileID > route.Second.Device.ProfileID {
		route.First, route.Second = route.Second, route.First
	}
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	before := testRelayAuthorityDigest(t, fixture.relaySessionTestFixture, authority, nil)
	if _, err := fixture.store.db.ExecContext(ctx, relayDirectConsentSchema); err != nil {
		t.Fatal(err)
	}
	if after := testRelayAuthorityDigest(t, fixture.relaySessionTestFixture, authority, nil); before != after {
		t.Fatal("empty optional ledger changed the pre-feature authority digest")
	}
	host := &directConsentHostFixture{confirmed: relayHostAuthorityHead{Revision: 2, Operation: strings.Repeat("a", 64), Digest: before}}
	if _, err := fixture.store.db.ExecContext(ctx, `INSERT INTO relay_server_authority (id,relay_id,generation_id,revision,operation,digest)
		VALUES (1,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, host.confirmed.Revision, host.confirmed.Operation, before); err != nil {
		t.Fatal(err)
	}
	_, _, secret, _ := relayHostObservationFixture()
	gate := &relayAuthorityGate{authority: authority, runtime: fixture.runtime(t, nil), project: "pawtalk-012345abcdef",
		secret: secret, clock: func() time.Time { return fixture.now },
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if request.Head != host.confirmed {
				return relayHostObservationResponse{}, errRelayHostObservationDenied
			}
			return validRelayHostTestResponse(t, secret, request), nil
		},
		transition: func(_ context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			if request.Predecessor != host.confirmed {
				t.Fatal("transition did not use the current authority")
			}
			host.transitions++
			switch request.Action {
			case relayHostPrepare:
				host.prepared = request.Successor
				if host.afterPrepare != nil {
					host.afterPrepare()
				}
			case relayHostFinalize:
				if request.Successor != host.prepared {
					t.Fatal("finalized an unprepared operation")
				}
				if host.failFinalize {
					return relayHostObservationResponse{}, errRelayHostObservationDenied
				}
				host.confirmed = host.prepared
			default:
				t.Fatal("unexpected transition")
			}
			mac, err := request.mac(secret, relayHostTransitionResponseDomain)
			return relayHostObservationResponse{MAC: hex.EncodeToString(mac)}, err
		}}
	publisher := relayDirectConsentPublisher{gate: gate, limits: relayDirectConsentLimits{maxPairs: 1,
		challengeTTL: 30 * time.Second, maxLease: 3 * time.Minute, policy: strings.Repeat("b", 64)}}
	terms := relayDirectConsentTerms{route: route, challenge: strings.Repeat("1", 64), challengeExpires: fixture.now.Add(20 * time.Second).UnixMilli()}
	return publisher, terms, host, fixture
}

// Synthetic authenticator for a single control-plane request. The isolated
// publisher has no HTTP path, scope, or caller in installed builds.
func directConsentTestActor(actor relayDirectRoutePairParticipant) relayDirectConsentActor {
	return func(context.Context, *sql.Tx) (relayDirectRoutePairParticipant, error) { return actor, nil }
}

func expectDirectConsentRoutes(t *testing.T, publisher relayDirectConsentPublisher, pair relayDirectConsentPair, want [2]int64) {
	t.Helper()
	err := publisher.gate.withCurrent(t.Context(), func(ctx context.Context, tx *sql.Tx) error {
		for i, address := range directRoutePairAddresses(pair.first, pair.second) {
			got, err := authorizeStoredRelayDirectRoute(ctx, tx, pair.scope, address, publisher.gate.clock())
			if want[i] == 0 {
				if !errors.Is(err, errRelayDirectRouteDenied) {
					t.Fatalf("route %d present before its authorization: %+v, %v", i, got, err)
				}
			} else if err != nil || got.Revision != want[i] {
				t.Fatalf("route %d = %+v, %v; want revision %d", i, got, err, want[i])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRelayDirectConsentPublisherRequiresTwoExactCurrentHalves(t *testing.T) {
	publisher, terms, host, _ := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	first, second := terms.route.First, terms.route.Second
	confirm := func(terms relayDirectConsentTerms, actor relayDirectRoutePairParticipant, authenticated relayDirectConsentActor,
		want bool, wantErr error) {
		t.Helper()
		got, err := publisher.confirm(ctx, terms, actor.Device, authenticated)
		if got != want || !errors.Is(err, wantErr) {
			t.Fatalf("confirmation = (%t, %v); want (%t, %v)", got, err, want, wantErr)
		}
	}
	confirm(terms, first, nil, false, errRelayDirectRouteDenied)
	confirm(terms, second, directConsentTestActor(first), false, errRelayDirectRouteDenied)
	wrong := terms
	wrong.route.Scope.GenerationID = strings.Repeat("f", 64)
	confirm(wrong, first, directConsentTestActor(first), false, errRelayDirectRouteDenied)
	confirm(terms, first, directConsentTestActor(first), false, nil)
	expectDirectConsentRoutes(t, publisher, terms.pair(), [2]int64{})
	confirm(terms, first, directConsentTestActor(first), false, nil)
	wrong = terms
	wrong.challenge = strings.Repeat("2", 64)
	confirm(wrong, second, directConsentTestActor(second), false, errRelayDirectRouteDenied)
	wrong = terms
	wrong.route.ExpiresAtMS--
	confirm(wrong, second, directConsentTestActor(second), false, errRelayDirectRouteDenied)
	if host.transitions != 2 {
		t.Fatalf("invalid or duplicate confirmations changed authority: %d transitions", host.transitions)
	}
	confirm(terms, second, directConsentTestActor(second), true, nil)
	expectDirectConsentRoutes(t, publisher, terms.pair(), [2]int64{1, 1})
	confirm(terms, second, directConsentTestActor(second), true, nil)
	confirm(terms, first, directConsentTestActor(first), true, nil)
	if host.transitions != 4 {
		t.Fatalf("activation or exact retry changed authority incorrectly: %d transitions", host.transitions)
	}
}

func TestRelayDirectConsentPublisherFencesPendingAndActivatedTerms(t *testing.T) {
	publisher, terms, host, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	pair := terms.pair()
	first, second := directConsentTestActor(terms.route.First), directConsentTestActor(terms.route.Second)
	if got, err := publisher.confirm(ctx, terms, pair.first, first); got || err != nil {
		t.Fatalf("first half = %t, %v", got, err)
	}
	revoke := strings.Repeat("6", 64)
	if err := publisher.invalidate(ctx, pair, 0, revoke, first); err != nil {
		t.Fatal(err)
	}
	if err := publisher.invalidate(ctx, pair, 0, revoke, first); err != nil || host.transitions != 4 {
		t.Fatalf("exact unilateral invalidation replay = %v, transitions %d", err, host.transitions)
	}
	if got, err := publisher.confirm(ctx, terms, pair.second, second); got || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("stale pending consent = %t, %v", got, err)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{})
	terms.fence++
	terms.challenge = strings.Repeat("7", 64)
	if got, err := publisher.confirm(ctx, terms, pair.second, second); got || err != nil {
		t.Fatalf("fresh half = %t, %v", got, err)
	}
	if got, err := publisher.confirm(ctx, terms, pair.first, first); !got || err != nil {
		t.Fatalf("fresh confirmation = %t, %v", got, err)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{1, 1})
	if err := publisher.invalidate(ctx, pair, 1, strings.Repeat("8", 64), second); err != nil {
		t.Fatal(err)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{})
	if _, err := fixture.store.db.ExecContext(ctx, `UPDATE main.relay_direct_route_consent SET fence=0`); err != nil {
		t.Fatal(err)
	}
	if err := publisher.gate.withCurrent(ctx, func(context.Context, *sql.Tx) error { return nil }); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("stale local consent fence passed Manager authority: %v", err)
	}
}

func TestRelayDirectConsentPublisherQuarantinesAmbiguousActivation(t *testing.T) {
	publisher, terms, host, _ := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	first, second := terms.route.First, terms.route.Second
	if _, err := publisher.confirm(ctx, terms, first.Device, directConsentTestActor(first)); err != nil {
		t.Fatal(err)
	}
	host.failFinalize = true
	if got, err := publisher.confirm(ctx, terms, second.Device, directConsentTestActor(second)); got ||
		!errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("ambiguous activation reported success: %t, %v", got, err)
	}
	if err := publisher.gate.withCurrent(ctx, func(context.Context, *sql.Tx) error {
		t.Fatal("ambiguous Manager completion exposed a committed route")
		return nil
	}); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("ambiguous activation did not quarantine the runtime: %v", err)
	}
	if got, err := publisher.confirm(ctx, terms, second.Device, directConsentTestActor(second)); got ||
		!errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("repeated activation bypassed ambiguous authority: %t, %v", got, err)
	}
}

func TestRelayDirectConsentPublisherRechecksFreshnessAfterHostPrepare(t *testing.T) {
	publisher, terms, host, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	first, second := terms.route.First, terms.route.Second
	terms.challengeExpires = fixture.now.Add(time.Second).UnixMilli()
	if got, err := publisher.confirm(ctx, terms, first.Device, directConsentTestActor(first)); got || err != nil {
		t.Fatalf("first half = %t, %v", got, err)
	}
	before := host.confirmed
	host.afterPrepare = func() { fixture.now = time.UnixMilli(terms.challengeExpires) }
	if got, err := publisher.confirm(ctx, terms, second.Device, directConsentTestActor(second)); got ||
		!errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("activation after challenge expiry = %t, %v", got, err)
	}
	if host.transitions != 3 || host.confirmed != before || host.prepared.Revision != before.Revision+1 {
		t.Fatalf("expired transition reached FINALIZE or skipped PREPARE: %+v", host)
	}
	tx := fixture.tx(t)
	defer tx.Rollback()
	pair := terms.pair()
	current, err := loadDirectRoutePair(ctx, tx, pair.scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil || current[0].Revision != 0 || current[1].Revision != 0 {
		t.Fatalf("expired activation wrote a route: %+v, %v", current, err)
	}
	row, err := loadRelayDirectConsent(ctx, tx, pair)
	if err != nil || row.confirmations != 1 {
		t.Fatalf("expired activation consumed the first half: %+v, %v", row, err)
	}
	_ = tx.Rollback()
	if err := publisher.gate.withCurrent(ctx, func(context.Context, *sql.Tx) error {
		t.Fatal("pending Manager recovery left the gate open")
		return nil
	}); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("prepared-but-uncommitted transition did not quarantine: %v", err)
	}
}

func TestRelayDirectConsentPublisherRechecksExpiryAndCapacity(t *testing.T) {
	publisher, terms, host, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	first, second := terms.route.First, terms.route.Second
	if _, err := publisher.confirm(ctx, terms, first.Device, directConsentTestActor(first)); err != nil {
		t.Fatal(err)
	}
	other := terms
	if first.Device.ProfileID == fixture.permission.RecipientID {
		other.route.First.Device.DeviceID = fixture.sibling
	} else {
		other.route.Second.Device.DeviceID = fixture.sibling
	}
	other.challenge = strings.Repeat("3", 64)
	if got, err := publisher.confirm(ctx, other, other.route.First.Device, directConsentTestActor(other.route.First)); got || !errors.Is(err, errRelayDirectRouteDenied) || host.transitions != 2 {
		t.Fatalf("another pending pair bypassed capacity: %t, %v, transitions %d", got, err, host.transitions)
	}
	fixture.now = time.UnixMilli(terms.challengeExpires)
	if got, err := publisher.confirm(ctx, terms, second.Device, directConsentTestActor(second)); got ||
		!errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("expired challenge was consumed: %t, %v", got, err)
	}
	expectDirectConsentRoutes(t, publisher, terms.pair(), [2]int64{})
	if err := publisher.invalidate(ctx, terms.pair(), 0, strings.Repeat("4", 64), directConsentTestActor(first)); err != nil {
		t.Fatalf("capacity prevented invalidating an existing pair: %v", err)
	}
}

func TestRelayDirectConsentPublisherReplacesOnlyExpiredPendingTerms(t *testing.T) {
	publisher, expired, host, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	pair := expired.pair()
	first, second := directConsentTestActor(expired.route.First), directConsentTestActor(expired.route.Second)
	if got, err := publisher.confirm(ctx, expired, pair.first, first); got || err != nil {
		t.Fatalf("first half = %t, %v", got, err)
	}

	fixture.now = time.UnixMilli(expired.challengeExpires)
	fresh := expired
	fresh.challengeExpires = fixture.now.Add(10 * time.Second).UnixMilli()
	if got, err := publisher.confirm(ctx, fresh, pair.second, second); got || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("extending an expired challenge revived old terms: %t, %v", got, err)
	}
	fresh.challenge = strings.Repeat("8", 64)
	if got, err := publisher.confirm(ctx, fresh, pair.second, second); got || err != nil {
		t.Fatalf("replacement consumed a prior confirmation: %t, %v", got, err)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{})
	if got, err := publisher.confirm(ctx, expired, pair.first, first); got || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("superseded confirmation was accepted: %t, %v", got, err)
	}
	if got, err := publisher.confirm(ctx, fresh, pair.first, first); !got || err != nil {
		t.Fatalf("two fresh halves did not activate: %t, %v", got, err)
	}

	fixture.now = time.UnixMilli(fresh.challengeExpires)
	newOffer := fresh
	newOffer.challenge = strings.Repeat("9", 64)
	newOffer.challengeExpires = fixture.now.Add(10 * time.Second).UnixMilli()
	if got, err := publisher.confirm(ctx, newOffer, pair.second, second); got || !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("expired challenge replaced a finalized permit: %t, %v", got, err)
	}
	if got, err := publisher.confirm(ctx, fresh, pair.second, second); !got || err != nil || host.transitions != 6 {
		t.Fatalf("historical retry changed finalized state: %t, %v, transitions %d", got, err, host.transitions)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{1, 1})
}

func TestRelayDirectConsentPublisherDoesNotWriteOnGrantChange(t *testing.T) {
	publisher, terms, host, _ := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	first, second := terms.route.First, terms.route.Second
	if _, err := publisher.confirm(ctx, terms, first.Device, directConsentTestActor(first)); err != nil {
		t.Fatal(err)
	}
	// Keep the local actor in its prior scope while the backing grant is lost.
	if _, err := publisher.gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
		now := publisher.gate.clock()
		if err := relaypolicy.Revoke(ctx, tx, now, relaypolicy.Revocation{GrantID: first.GrantID}); err != nil {
			return err
		}
		policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
		err := relaypolicy.IssueGrant(ctx, tx, now, policy, relaypolicy.GrantRequest{
			ID: first.GrantID, ProfileID: first.Device.ProfileID, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour),
		})
		if !errors.Is(err, relaypolicy.ErrGrantExists) {
			t.Fatalf("same grant ID could be reissued: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := publisher.confirm(ctx, terms, second.Device, directConsentTestActor(second)); got ||
		!errors.Is(err, errRelayDirectRouteDenied) || host.transitions != 4 {
		t.Fatalf("changed grant authorized old terms: %t, %v, transitions %d", got, err, host.transitions)
	}
	expectDirectConsentRoutes(t, publisher, terms.pair(), [2]int64{})
}

func TestRelayDirectConsentPublisherDoesNotRestoreAcrossGeneration(t *testing.T) {
	publisher, terms, _, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	actor := directConsentTestActor(terms.route.First)
	if _, err := publisher.confirm(ctx, terms, terms.pair().first, actor); err != nil {
		t.Fatal(err)
	}
	if err := publisher.invalidate(ctx, terms.pair(), 0, strings.Repeat("6", 64), actor); err != nil {
		t.Fatal(err)
	}
	reset := newRelayResetTestFixture(t, fixture.relaySessionTestFixture)
	if err := reset.successor.resetGeneration(ctx, fixture.scope, reset.approved); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*) FROM main.relay_direct_route_consent`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("old-generation consent or fence retained after reset: %d, %v", rows, err)
	}
	if got, err := publisher.confirm(ctx, terms, terms.pair().first, actor); got || !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("prior generation accepted old terms: %t, %v", got, err)
	}
}
