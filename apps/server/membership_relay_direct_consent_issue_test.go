package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Run after the real Node first-contact flow has settled the original mailbox
// packet. The opaque response uses existing Relay metadata operations. Roll
// these changes back so the caller can keep testing the original journal.
func testIssueConsentFromSettledContact(t *testing.T, fixture *relaySessionTestFixture, gate *relayAuthorityGate,
	limits relaypolicy.FriendRequestQueueLimits, requestID string, requester, responder relayDirectRoutePairParticipant,
) {
	t.Helper()
	ctx := t.Context()
	tx := fixture.tx(t)
	defer tx.Rollback()
	if present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable); err != nil || present {
		t.Fatalf("expected the optional consent ledger to be absent before the first offer: present=%t, err=%v", present, err)
	}
	now := fixture.now
	publisher := relayDirectConsentPublisher{gate: gate, limits: relayDirectConsentLimits{
		maxPairs: 2, challengeTTL: 10 * time.Second, maxLease: time.Minute, policy: strings.Repeat("a", 64),
	}}
	key := relaypolicy.FriendRequestInboxKey{RequesterID: requester.Device.ProfileID, RequestID: requestID}
	window := relayDirectConsentIssueWindow{challenge: strings.Repeat("c", 64), challengeEnds: now.Add(time.Second),
		leaseEnds: now.Add(20 * time.Second), policyEnds: now.Add(time.Minute)}
	prepare := func(actor relayDirectRoutePairParticipant, offer relayDirectConsentIssueWindow) (relayDirectConsentTerms, error) {
		return publisher.prepareSettledConsentOffer(ctx, tx, now, actor, key, offer)
	}
	if _, err := prepare(requester, window); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("missing response authorized a consent offer: %v", err)
	}
	record, duplicate, err := relaypolicy.ReserveFriendResolution(ctx, tx, fixture.scope, now, key, limits,
		now.Add(5*time.Second), []byte("opaque response"))
	if err != nil || duplicate {
		t.Fatalf("reserve opaque response: duplicate=%t, err=%v", duplicate, err)
	}
	if err := relaypolicy.RecordFriendResolutionPublication(ctx, tx, fixture.scope, key, record, 42); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(requester, window); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("unacknowledged response authorized a consent offer: %v", err)
	}
	if _, err := relaypolicy.AcknowledgeFriendResolution(ctx, tx, fixture.scope, now, key, record.Digest); err != nil {
		t.Fatal(err)
	}
	left, err := prepare(requester, window)
	if err != nil {
		t.Fatal(err)
	}
	right, err := prepare(responder, window)
	if err != nil || right != left || left.route.ExpiresAtMS != window.leaseEnds.UnixMilli() {
		t.Fatalf("offer differs by requesting participant: %+v, %v", right, err)
	}
	wrongDevice := requester
	wrongDevice.Device.DeviceID = strings.Repeat("f", 64)
	if _, err := prepare(wrongDevice, window); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("same profile with a different device read the offer: %v", err)
	}
	longer := window
	longer.challengeEnds = now.Add(6 * time.Second)
	if _, err := prepare(requester, longer); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("offer exceeded acknowledged response lifetime: %v", err)
	}
	if _, err := authorizeStoredRelayDirectRoute(ctx, tx, fixture.scope,
		directRoutePairAddresses(left.route.First.Device, left.route.Second.Device)[0], now); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("preparing an offer created a route: %v", err)
	}
	if present, err := relayStrictRouteTablePresent(ctx, tx, relayDirectConsentTable); err != nil || present {
		t.Fatalf("preparation altered the optional consent ledger: present=%t, err=%v", present, err)
	}
	if _, err := tx.ExecContext(ctx, "CREATE VIEW main.relay_direct_route_consent AS SELECT 1 AS fence"); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(requester, window); !errors.Is(err, errRelayServerAuthorityMismatch) {
		t.Fatalf("invalid consent journal shape did not deny issuance: %v", err)
	}
}
