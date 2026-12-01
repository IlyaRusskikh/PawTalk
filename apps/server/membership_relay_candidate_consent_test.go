//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayCandidateConsentRequiresBothExactTLSDevices(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	publisher, terms, host, fixture := newDirectConsentSessionTestFixture(t)
	gate := publisher.gate
	pair := terms.pair()
	mailbox := relayDeviceMailbox{gate: gate, broker: &relayDeviceMailboxTestBroker{}, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 2}}
	disabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	policy := *mailbox.directConsent
	policy.candidate = &relayCandidateConsentPolicy{maxPending: 2, maxPendingPerProfile: 1, maxOffers: 1, ttl: time.Minute}
	mailbox.directConsent = &policy
	enabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer,
		device relayDirectRoutePairDevice, scopes relayRequestScope, advertised string,
	) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID,
			scopes, directConsentTestDeviceKey(t, device.DeviceID), "")
		if headers.Get(relayCandidateConsentHeader) != advertised {
			t.Fatal("candidate consent was advertised on the wrong TLS session")
		}
		return peer
	}
	left, right := open(enabled, pair.first, relayDirectConsentSessionScopes, "1"), open(enabled, pair.second, relayDirectConsentSessionScopes, "1")
	sibling := open(enabled, relayDirectRoutePairDevice{ProfileID: fixture.permission.RecipientID, DeviceID: fixture.sibling},
		relayDirectConsentSessionScopes, "1")
	limited := open(enabled, pair.first, relayDirectSend, "")
	send := func(peer *relayAttachmentHTTPTestPeer, packet map[string]any, code int, response any) {
		t.Helper()
		reply := peer.post(t, ctx, packet)
		if reply.StatusCode != code {
			t.Fatalf("mailbox request %v got status %d, want %d", packet, reply.StatusCode, code)
		}
		readRelayAttachmentHTTPTestResponse(t, reply, code, response)
	}
	now := fixture.now
	join := func(nonce string, deadline time.Time, peer relayDirectRoutePairDevice) map[string]any {
		return map[string]any{"op": "joinRouteCandidateConsent", "rendezvousId": nonce, "expiresAtMs": deadline.UnixMilli(),
			"peerProfileId": peer.ProfileID, "peerDeviceId": peer.DeviceID}
	}
	expectWaiting := func(peer *relayAttachmentHTTPTestPeer, packet map[string]any) {
		t.Helper()
		var got map[string]any
		send(peer, packet, http.StatusOK, &got)
		if len(got) != 1 || got["status"] != "waiting" {
			t.Fatalf("first participant received more than a generic waiting response: %+v", got)
		}
	}
	nonce := strings.Repeat("a", 64)
	expires := now.Add(25 * time.Second)
	fromLeft, fromRight := join(nonce, expires, pair.second), join(nonce, expires, pair.first)
	send(limited, fromLeft, http.StatusForbidden, nil)
	gate.runtime.discardCredential(limited.credential)
	off := open(disabled, pair.first, relayDirectConsentSessionScopes, "")
	send(off, fromLeft, http.StatusForbidden, nil)
	gate.runtime.discardCredential(off.credential)
	rightCredential := right.credential
	right.credential = left.credential
	send(right, fromLeft, http.StatusForbidden, nil)
	right.credential = rightCredential

	// A target without any admission or roster is indistinguishable from an
	// existing target before the reciprocal actor has joined.
	deadNonce := strings.Repeat("b", 64)
	deadline := now.Add(5 * time.Second)
	unknown := relayDirectRoutePairDevice{ProfileID: strings.Repeat("c", 64), DeviceID: strings.Repeat("d", 64)}
	expectWaiting(left, join(deadNonce, deadline, unknown))
	expectWaiting(left, join(deadNonce, deadline, unknown))
	send(left, fromLeft, http.StatusForbidden, nil) // exact initiating profile is already at its pending cap
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	fixture.now = deadline
	fence.Unlock()
	expectWaiting(left, fromLeft)
	send(left, join(deadNonce, deadline, unknown), http.StatusForbidden, nil)
	expectWaiting(left, fromLeft)
	// A different deadline is a different descriptor and has no access to
	// the prior half or its peer state.
	expectWaiting(right, join(nonce, expires.Add(time.Second), pair.first))

	var ready, replay relayCandidateConsentReply
	fence.Lock()
	gate.pausedIngress = &relayIngressPausePolicy{}
	fence.Unlock()
	expectWaiting(left, fromLeft)
	send(right, fromRight, http.StatusServiceUnavailable, nil)
	fence.Lock()
	gate.pausedIngress = nil
	fence.Unlock()
	send(right, fromRight, http.StatusOK, &ready)
	send(left, fromLeft, http.StatusOK, &replay)
	if ready != replay || ready.Status != "ready" || !validHexID(ready.Digest, 64) ||
		ready.ChallengeExpiresAtMS != expires.UnixMilli() || ready.RouteExpiresAtMS <= ready.ChallengeExpiresAtMS {
		t.Fatalf("devices received different or invalid canonical terms: %+v %+v", ready, replay)
	}
	approve := map[string]any{"op": "confirmDirectConsent", "digest": ready.Digest}
	lookup := map[string]any{"op": "lookupDirectConsent", "digest": ready.Digest}
	send(sibling, approve, http.StatusForbidden, nil)
	off = open(disabled, pair.first, relayDirectConsentSessionScopes, "")
	send(off, approve, http.StatusForbidden, nil)
	gate.runtime.discardCredential(off.credential)
	var lookupResult relayDirectConsentHTTPStatus
	send(left, lookup, http.StatusOK, &lookupResult)
	if lookupResult.Active {
		t.Fatal("rendezvous alone enabled the route")
	}
	var result map[string]bool
	send(left, approve, http.StatusOK, &result)
	if result["committed"] {
		t.Fatal("one B confirmation enabled the route")
	}
	send(right, lookup, http.StatusOK, &lookupResult)
	if lookupResult != (relayDirectConsentHTTPStatus{}) {
		t.Fatalf("pending response revealed route state: %+v", lookupResult)
	}
	send(right, approve, http.StatusOK, &result)
	if !result["committed"] {
		t.Fatal("both exact B confirmations did not enable the route")
	}
	send(left, lookup, http.StatusOK, &lookupResult)
	if !lookupResult.Active || lookupResult.SendRevision != 1 || lookupResult.ReceiveRevision != 1 {
		t.Fatalf("bilateral B lookup: %+v", lookupResult)
	}
	send(left, map[string]any{"op": "invalidateDirectConsent", "digest": ready.Digest, "requestId": strings.Repeat("e", 64)},
		http.StatusOK, nil)
	send(right, fromRight, http.StatusForbidden, nil)
	fence.Lock()
	fixture.now = expires
	fence.Unlock()
	fresh := strings.Repeat("f", 64)
	freshExpires := now.Add(45 * time.Second)
	expectWaiting(left, join(fresh, freshExpires, pair.second))
	send(right, join(fresh, freshExpires, pair.first), http.StatusForbidden, nil)

	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var raw bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.relay_candidate_consents
			WHERE rendezvous_digest=? OR rendezvous_digest=?)`, nonce, deadNonce).Scan(&raw); err != nil {
			return err
		}
		if raw {
			t.Error("stored a raw rendezvous nonce")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fence.Lock()
	defer fence.Unlock()
	if host.transitions != 16 {
		t.Fatalf("expected eight real Host mutations and no mutations from unauthorized or exact repeated calls, transitions=%d", host.transitions)
	}
}

func TestRelayCandidateConsentOfferCapacityAndSafeCollection(t *testing.T) {
	publisher, terms, _, fixture := newDirectConsentSessionTestFixture(t)
	ctx := t.Context()
	scope := fixture.scope
	gate := publisher.gate
	at := fixture.now
	candidateTerms := terms
	if candidateTerms.route.First.Device.ProfileID == fixture.permission.RecipientID {
		candidateTerms.route.First.Device.DeviceID = fixture.sibling
	} else {
		candidateTerms.route.Second.Device.DeviceID = fixture.sibling
	}
	digest := func(terms relayDirectConsentTerms) string {
		t.Helper()
		result, err := terms.digest(publisher.limits.policy)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	ordinary := relaypolicy.FriendRequestInboxKey{RequesterID: terms.route.First.Device.ProfileID, RequestID: strings.Repeat("a", 64)}
	candidate := relaypolicy.FriendRequestInboxKey{RequesterID: candidateTerms.route.First.Device.ProfileID,
		RequestID: relayCandidateConsentOfferPrefix + strings.Repeat("b", 64)}
	change := func(id string, work func(context.Context, *sql.Tx) error) error {
		t.Helper()
		_, err := gate.change(ctx, strings.Repeat(id, 64), work)
		return err
	}
	if err := change("c", func(ctx context.Context, tx *sql.Tx) error {
		if _, err := storeRelayDirectConsentOffer(ctx, tx, candidate, candidateTerms, digest(candidateTerms), 1, at); err != nil {
			return err
		}
		_, err := storeRelayDirectConsentOffer(ctx, tx, ordinary, terms, digest(terms), 1, at)
		return err
	}); err != nil {
		t.Fatalf("candidate offer exhausted independent first-contact quota: %v", err)
	}
	if err := change("d", func(ctx context.Context, tx *sql.Tx) error {
		next := relayDirectConsentOffer{Key: candidate, Terms: candidateTerms, Digest: digest(candidateTerms)}
		next.Key.RequestID = relayCandidateConsentOfferPrefix + strings.Repeat("d", 64)
		next.Terms.challenge = strings.Repeat("d", 64)
		next.Digest = digest(next.Terms)
		return relayCandidateConsentSingleRow(insertRelayDirectConsentOffer(ctx, tx, next, 1))
	}); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("second candidate bypassed its independent cap: %v", err)
	}
	if err := change("e", func(ctx context.Context, tx *sql.Tx) error {
		if err := pruneUnusedRelayCandidateOffers(ctx, tx, scope, candidateTerms.challengeExpires); err != nil {
			return err
		}
		if _, err := loadRelayStoredConsentOffer(ctx, tx, scope, candidate); err != nil {
			return err
		}
		if err := pruneUnusedRelayCandidateOffers(ctx, tx, scope, candidateTerms.route.ExpiresAtMS); err != nil {
			return err
		}
		if _, err := loadRelayStoredConsentOffer(ctx, tx, scope, candidate); !errors.Is(err, sql.ErrNoRows) {
			return errRelayDirectRouteDenied
		}
		_, err := loadRelayStoredConsentOffer(ctx, tx, scope, ordinary)
		return err
	}); err != nil {
		t.Fatalf("candidate-only collection did not preserve the ordinary offer: %v", err)
	}
	confirmed := relayDirectConsentOffer{Key: candidate, Terms: candidateTerms, Digest: digest(candidateTerms)}
	if err := change("f", func(ctx context.Context, tx *sql.Tx) error {
		return relayCandidateConsentSingleRow(insertRelayDirectConsentOffer(ctx, tx, confirmed, 1))
	}); err != nil {
		t.Fatalf("eligible expired offer still occupied candidate capacity: %v", err)
	}
	if committed, err := publisher.confirm(ctx, candidateTerms, candidateTerms.route.First.Device,
		directConsentTestActor(candidateTerms.route.First)); err != nil || committed {
		t.Fatalf("first confirmation committed=%t: %v", committed, err)
	}
	if err := change("9", func(ctx context.Context, tx *sql.Tx) error {
		if err := pruneUnusedRelayCandidateOffers(ctx, tx, scope, candidateTerms.route.ExpiresAtMS); err != nil {
			return err
		}
		_, err := loadRelayStoredConsentOffer(ctx, tx, scope, candidate)
		return err
	}); !errors.Is(err, errRelayDirectConsentUnchanged) && err != nil {
		t.Fatalf("candidate-only collection removed confirmation evidence: %v", err)
	}
}
