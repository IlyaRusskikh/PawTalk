package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDirectConsentExistingFriendSiblingKeepsExactBilateralAuthority(t *testing.T) {
	ctx := t.Context()
	publisher, anchor, host, fixture := newDirectConsentPublisherFixture(t)
	publisher.limits.maxPairs = 2
	mailbox := relayDeviceMailbox{gate: publisher.gate, authorize: authorizeStoredRelayDirectRoute,
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 2}}
	retained, original := anchor.route.First, anchor.route.Second
	if original.Device.ProfileID != fixture.permission.RecipientID {
		retained, original = original, retained
	}
	sibling := original
	sibling.Device.DeviceID = fixture.sibling
	sibling.GrantID = "separate-sibling-grant"
	anchorOffer := testDirectConsentOffer(t, publisher, anchor)
	changeTestDirectConsentOffer(t, publisher, fixture, anchorOffer, strings.Repeat("d", 64))
	window := relayDirectConsentIssueWindow{challenge: strings.Repeat("2", 64), challengeEnds: fixture.now.Add(5 * time.Second),
		leaseEnds: fixture.now.Add(2 * time.Minute), policyEnds: fixture.now.Add(2 * time.Minute)}
	create := func(left, right relayDirectRoutePairParticipant, attempt string) (relayDirectConsentOffer, error) {
		t.Helper()
		return mailbox.prepareSiblingConsentOffer(ctx, anchorOffer.Digest, strings.Repeat(attempt, 64), "", window,
			directConsentTestActor(left), directConsentTestActor(right))
	}
	deny := func(left, right relayDirectRoutePairParticipant, attempt string) {
		t.Helper()
		transitions := host.transitions
		if got, err := create(left, right, attempt); got != (relayDirectConsentOffer{}) ||
			!errors.Is(err, errRelayDirectRouteDenied) || host.transitions != transitions {
			t.Fatalf("denied sibling proposal mutated Host: offer=%+v, transitions=%d/%d, err=%v",
				got, host.transitions, transitions, err)
		}
	}
	confirm := func(terms relayDirectConsentTerms, actor relayDirectRoutePairParticipant, want bool) {
		t.Helper()
		if committed, err := publisher.confirm(ctx, terms, actor.Device, directConsentTestActor(actor)); err != nil || committed != want {
			t.Fatalf("exact bilateral confirmation = %t, %v (expected %t)", committed, err, want)
		}
	}

	deny(retained, sibling, "3")
	confirm(anchor, retained, false)
	deny(retained, sibling, "3")
	confirm(anchor, original, true)
	deny(retained, sibling, "3") // Still lacks its own active grant.
	if _, err := publisher.gate.change(ctx, strings.Repeat("4", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: sibling.GrantID, ProfileID: sibling.Device.ProfileID,
				ExpiresAt: fixture.now.Add(time.Minute), Source: relaypolicy.OperatorGrant})
	}); err != nil {
		t.Fatal(err)
	}
	deny(retained, original, "3")
	deny(original, sibling, "3")
	stale := sibling
	stale.RosterHead = strings.Repeat("f", 64)
	deny(retained, stale, "3")
	foreign := sibling
	foreign.Device.DeviceID = strings.Repeat("f", 64)
	deny(retained, foreign, "3")

	offer, err := create(retained, sibling, "3")
	if err != nil || offer.Digest == anchorOffer.Digest || !strings.HasPrefix(offer.Key.RequestID, relayDirectSiblingOfferPrefix) ||
		offer.Terms.route.ExpiresAtMS != min(anchor.route.ExpiresAtMS, fixture.now.Add(time.Minute).UnixMilli()) {
		t.Fatalf("exact sibling offer not stored through its bounded authority: %+v, %v", offer, err)
	}
	transitions := host.transitions
	if replay, err := create(retained, sibling, "3"); replay != offer || err != nil || host.transitions != transitions {
		t.Fatalf("same attempt did not return its durable offer: %+v, %v", replay, err)
	}
	deny(retained, sibling, "5") // A live offer owns this exact device pair.
	if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		byDigest, err := loadRelayDirectConsentOfferByDigest(ctx, tx, fixture.scope, offer.Digest)
		if err != nil || byDigest != offer {
			t.Fatalf("ordinary exact digest cannot find this stored offer: %+v, %v", byDigest, err)
		}
		if _, err := loadRelayDirectConsentOffer(ctx, tx, fixture.scope, offer.Key); !errors.Is(err, errRelayDirectRouteDenied) {
			t.Fatal("first-contact issue key unexpectedly selected a sibling offer")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expectDirectConsentRoutes(t, publisher, offer.Terms.pair(), [2]int64{})
	if committed, err := publisher.confirm(ctx, offer.Terms, original.Device, directConsentTestActor(original)); committed ||
		!errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatal("anchor's opposite device confirmed a sibling's terms")
	}
	confirm(offer.Terms, retained, false)
	expectDirectConsentRoutes(t, publisher, offer.Terms.pair(), [2]int64{})
	replacement := window
	replacement.challenge = strings.Repeat("c", 64)
	replacement.challengeEnds = fixture.now.Add(10 * time.Second)
	retry := func(predecessor string) (relayDirectConsentOffer, error) {
		t.Helper()
		return mailbox.prepareSiblingConsentOffer(ctx, anchorOffer.Digest, strings.Repeat("5", 64), predecessor, replacement,
			directConsentTestActor(retained), directConsentTestActor(sibling))
	}
	if _, err := retry(offer.Digest); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatal("a live single half was erased", err)
	}
	fixture.now = time.UnixMilli(offer.Terms.challengeExpires)
	deny(retained, sibling, "3")
	deny(retained, sibling, "5")
	if _, err := retry(strings.Repeat("e", 64)); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatal("a different predecessor replaced the expired half", err)
	}
	fresh, err := retry(offer.Digest)
	if err != nil || fresh.Digest == offer.Digest || fresh.Key == offer.Key || fresh.Terms.fence != 0 {
		t.Fatalf("expired single half did not permit a fresh attempt: %+v, %v", fresh, err)
	}
	transitions = host.transitions
	if replay, err := retry(offer.Digest); replay != fresh || err != nil || host.transitions != transitions {
		t.Fatalf("replacement attempt was not idempotent: %+v, %v", replay, err)
	}
	if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := loadRelayDirectConsentOfferByDigest(ctx, tx, fixture.scope, offer.Digest)
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("old digest still resolves after replacement: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if committed, err := publisher.confirm(ctx, offer.Terms, sibling.Device, directConsentTestActor(sibling)); committed ||
		!errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatal("expired terms still accepted a second confirmation", err)
	}
	confirm(fresh.Terms, sibling, false)
	expectDirectConsentRoutes(t, publisher, fresh.Terms.pair(), [2]int64{})
	confirm(fresh.Terms, retained, true)
	expectDirectConsentRoutes(t, publisher, fresh.Terms.pair(), [2]int64{1, 1})
	if err := publisher.invalidate(ctx, fresh.Terms.pair(), 0, strings.Repeat("6", 64), directConsentTestActor(retained)); err != nil {
		t.Fatal(err)
	}
	if _, err := retry(offer.Digest); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatal("replacement terms could be replayed after revocation", err)
	}
	deny(retained, sibling, "3")
	deny(retained, sibling, "7")
	expectDirectConsentRoutes(t, publisher, anchor.pair(), [2]int64{1, 1})

	writing := newTestMemberSigner(72)
	existing := newTestMemberSigner(73)
	added := newTestMemberSigner(74)
	var changed verifiedRelayRoster
	if _, err := publisher.gate.change(ctx, strings.Repeat("8", 64), func(ctx context.Context, tx *sql.Tx) error {
		current, err := loadRelayRoster(ctx, tx, fixture.scope, sibling.Device.ProfileID)
		if err != nil {
			return err
		}
		proof := signTestRelayRoster(t, writing.root, writing.device, current.verifiedRelayRoster, fixture.now, existing.device, added.device)
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, sibling.Device.ProfileID, fixture.now, 15*time.Minute, 4, proof,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err == nil && decision != relayRosterAccepted {
			t.Fatal("test roster successor was not accepted")
		}
		changed = verifiedTestRelayRoster(t, proof)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	newlyAdded := sibling
	newlyAdded.Device.DeviceID = publicKeyID(added.device.Public().(ed25519.PublicKey))
	newlyAdded.RosterHead = changed.head
	deny(retained, newlyAdded, "9")
	newlyAdded.RosterHead = original.RosterHead
	deny(retained, newlyAdded, "9") // Presenting the old head cannot keep the anchor active.
}

func TestRelayCandidateSiblingAnchorRequiresCurrentExactPolicyAndGrant(t *testing.T) {
	ctx := t.Context()
	publisher, anchor, _, fixture := newDirectConsentPublisherFixture(t)
	publisher.limits.maxPairs = 2
	mailbox := relayDeviceMailbox{gate: publisher.gate, authorize: authorizeStoredRelayDirectRoute,
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 2,
			candidate: &relayCandidateConsentPolicy{maxPending: 2, maxPendingPerProfile: 1,
				maxOffers: 2, ttl: time.Minute}}}
	retained, original := anchor.route.First, anchor.route.Second
	if original.Device.ProfileID != fixture.permission.RecipientID {
		retained, original = original, retained
	}
	offer := testDirectConsentOffer(t, publisher, anchor)
	offer.Key.RequestID = relayCandidateConsentOfferPrefix + strings.Repeat("a", 64)
	changeTestDirectConsentOffer(t, publisher, fixture, offer, strings.Repeat("b", 64))
	for index, participant := range []relayDirectRoutePairParticipant{retained, original} {
		committed, err := publisher.confirm(ctx, anchor, participant.Device, directConsentTestActor(participant))
		if err != nil || committed != (index == 1) {
			t.Fatalf("candidate vote %d: committed=%t err=%v", index, committed, err)
		}
	}
	check := func(actor relayDirectRoutePairParticipant, siblingID string) bool {
		t.Helper()
		var allowed bool
		if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			peer, expires, err := mailbox.verifySiblingConsentAnchor(ctx, tx, fixture.now, offer.Digest, actor, siblingID)
			allowed = err == nil && peer == original && expires.After(fixture.now)
			if err != nil && !errors.Is(err, errRelayDirectRouteDenied) {
				return err
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return allowed
	}
	if !check(retained, fixture.sibling) || check(original, fixture.sibling) ||
		check(retained, strings.Repeat("f", 64)) {
		t.Fatal("candidate sibling anchor did not bind the exact current contact and target roster device")
	}
	mailbox.directConsent.candidate = nil
	if check(retained, fixture.sibling) {
		t.Fatal("candidate anchor remained usable after its policy was disabled")
	}
	mailbox.directConsent.candidate = &relayCandidateConsentPolicy{maxPending: 2, maxPendingPerProfile: 1,
		maxOffers: 2, ttl: time.Minute}
	if _, err := publisher.gate.change(ctx, strings.Repeat("c", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := relaypolicy.RevokeGrantLineage(ctx, tx, fixture.now, retained.GrantID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if check(retained, fixture.sibling) {
		t.Fatal("candidate anchor survived revocation of its exact participant grant")
	}
}
