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

func TestRelaySamePairConsentRefreshPreparation(t *testing.T) {
	publisher, old, host, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	digest, err := old.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	key := relaypolicy.FriendRequestInboxKey{RequesterID: old.route.First.Device.ProfileID, RequestID: strings.Repeat("3", 64)}
	_, err = publisher.gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := storeRelayDirectConsentOffer(ctx, tx, key, old, digest, 10, fixture.now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, actor := range []relayDirectRoutePairParticipant{old.route.First, old.route.Second} {
		committed, err := publisher.confirm(ctx, old, actor.Device, directConsentTestActor(actor))
		if err != nil || committed != (i == 1) {
			t.Fatalf("old consent confirmation %d: committed=%t, err=%v", i, committed, err)
		}
	}
	window := relayDirectConsentIssueWindow{
		challenge: strings.Repeat("e", 64), challengeEnds: fixture.now.Add(10 * time.Second),
		leaseEnds: fixture.now.Add(publisher.limits.maxLease), policyEnds: fixture.now.Add(publisher.limits.maxLease),
	}
	prepare := func(actor relayDirectRoutePairParticipant, anchor string, window relayDirectConsentIssueWindow) (relayDirectConsentTerms, error) {
		t.Helper()
		var terms relayDirectConsentTerms
		err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			terms, err = publisher.prepareSamePairConsentRefresh(ctx, tx, fixture.now, actor, anchor, window)
			return err
		})
		return terms, err
	}
	denied := func(actor relayDirectRoutePairParticipant, anchor string, window relayDirectConsentIssueWindow) {
		t.Helper()
		if result, err := prepare(actor, anchor, window); result != (relayDirectConsentTerms{}) || !errors.Is(err, errRelayDirectRouteDenied) {
			t.Fatalf("ineligible refresh: terms=%+v err=%v", result, err)
		}
	}
	changed, unchanged := old.route.First, old.route.Second
	if changed.Device.ProfileID != fixture.permission.RecipientID {
		changed, unchanged = unchanged, changed
	}
	denied(changed, digest, window)

	signer := newTestMemberSigner(72)
	sibling := newTestMemberSigner(73)
	_, err = publisher.gate.change(ctx, strings.Repeat("f", 64), func(ctx context.Context, tx *sql.Tx) error {
		current, err := loadRelayRoster(ctx, tx, fixture.scope, changed.Device.ProfileID)
		if err != nil {
			return err
		}
		next := signTestRelayRoster(t, signer.root, signer.device, current.verifiedRelayRoster, fixture.now, sibling.device)
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, changed.Device.ProfileID, fixture.now, 15*time.Minute, 10, next,
			func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			t.Fatalf("publish retained-device roster: %s, %v", decision, err)
		}
		changed.RosterHead = verifiedTestRelayRoster(t, next).head
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	transitions := host.transitions
	denied(changed, strings.Repeat("a", 64), window)
	wrong := changed
	wrong.Device.DeviceID = fixture.sibling
	denied(wrong, digest, window)
	wrong = changed
	wrong.GrantID = "different-grant"
	denied(wrong, digest, window)
	wrong = changed
	wrong.RosterHead = strings.Repeat("a", 64)
	denied(wrong, digest, window)
	replay := window
	replay.challenge = old.challenge
	denied(changed, digest, replay)

	next, err := prepare(changed, digest, window)
	if err != nil || next.pair() != old.pair() || next.fence != old.fence || next.challenge != window.challenge ||
		next.route.ExpectedRevisions != [2]int64{1, 1} || next.route.ExpiresAtMS > old.route.ExpiresAtMS ||
		next.route.PolicyExpiresAtMS > old.route.PolicyExpiresAtMS {
		t.Fatalf("refresh preparation: %+v, %v", next, err)
	}
	if next.route.First != changed && next.route.Second != changed {
		t.Fatal("refresh did not bind the changed roster head")
	}
	if peerTerms, err := prepare(unchanged, digest, window); err != nil || peerTerms != next || host.transitions != transitions {
		t.Fatalf("peer calculated different terms or preparation wrote authority: %+v, %v", peerTerms, err)
	}
	issue := func(actor relayDirectRoutePairParticipant) string {
		t.Helper()
		var offered relayDirectConsentTerms
		operation, err := randomHex(32)
		if err != nil {
			t.Fatal(err)
		}
		_, err = publisher.gate.change(ctx, operation, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			offered, err = publisher.issueSamePairConsentRefresh(ctx, tx, fixture.now, actor, digest, window, 10)
			return err
		})
		if err != nil && !errors.Is(err, errRelayDirectConsentUnchanged) {
			t.Fatal(err)
		}
		value, err := offered.digest(publisher.limits.policy)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	confirm := func(actor relayDirectRoutePairParticipant, offer string, wantErr error) {
		t.Helper()
		operation, err := randomHex(32)
		if err != nil {
			t.Fatal(err)
		}
		_, err = publisher.gate.change(ctx, operation, func(ctx context.Context, tx *sql.Tx) error {
			committed, err := publisher.confirmSamePairConsentRefresh(ctx, tx, fixture.now, actor, digest, offer)
			if committed {
				t.Fatal("one confirmation activated the route")
			}
			return err
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("refresh confirmation: %v, want %v", err, wantErr)
		}
	}
	firstOffer := issue(changed)
	if offered := issue(unchanged); firstOffer != offered {
		t.Fatal("issued different offers to the two devices")
	}
	confirm(changed, firstOffer, nil)
	confirm(changed, firstOffer, errRelayDirectConsentUnchanged)

	fixture.now = window.challengeEnds.Add(time.Millisecond)
	window.challenge = strings.Repeat("6", 64)
	window.challengeEnds = fixture.now.Add(10 * time.Second)
	window.policyEnds = fixture.now.Add(publisher.limits.maxLease)
	confirm(unchanged, firstOffer, errRelayDirectRouteDenied)
	secondOffer := issue(unchanged)
	if firstOffer == secondOffer {
		t.Fatal("expired challenge was reused")
	}
	confirm(changed, firstOffer, errRelayDirectRouteDenied)
	confirm(unchanged, secondOffer, nil)

	if err := publisher.invalidate(ctx, old.pair(), old.fence, strings.Repeat("2", 64), directConsentTestActor(changed)); err != nil {
		t.Fatal(err)
	}
	denied(changed, digest, window)
	confirm(changed, secondOffer, errRelayDirectRouteDenied)
}
