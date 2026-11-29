//go:build linux || windows

package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDirectConsentSiblingCollectionSignedTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	publisher, anchor, host, fixture := newDirectConsentSessionTestFixture(t)
	publisher.limits.maxPairs = 2
	retained, original := anchor.route.First, anchor.route.Second
	if original.Device.ProfileID != fixture.permission.RecipientID {
		retained, original = original, retained
	}
	sibling := original.Device
	sibling.DeviceID = fixture.sibling
	anchorOffer := testDirectConsentOffer(t, publisher, anchor)
	changeTestDirectConsentOffer(t, publisher, fixture, anchorOffer, strings.Repeat("a", 63)+"2")
	for index, actor := range []relayDirectRoutePairParticipant{retained, original} {
		if committed, err := publisher.confirm(ctx, anchor, actor.Device, directConsentTestActor(actor)); err != nil || committed != (index == 1) {
			t.Fatalf("setup anchor half %d = %t, %v", index, committed, err)
		}
	}
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: &relayDeviceMailboxTestBroker{}, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 2}}
	dialDisabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	policy := *mailbox.directConsent
	policy.sibling = &relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 5 * time.Second}
	mailbox.directConsent = &policy
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer, device relayDirectRoutePairDevice,
		scopes relayRequestScope, capability string,
	) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID,
			scopes, directConsentTestDeviceKey(t, device.DeviceID), "")
		if headers.Get("PawTalk-Sibling-Consent") != capability {
			t.Fatal("unexpected sibling-consent capability")
		}
		return peer
	}
	retainedPeer := open(dial, retained.Device, relayDirectConsentSessionScopes, "1")
	siblingPeer := open(dial, sibling, relayDirectConsentSessionScopes, "1")
	originalPeer := open(dial, original.Device, relayDirectConsentSessionScopes, "1")
	disabledPeer := open(dialDisabled, retained.Device, relayDirectConsentSessionScopes, "")
	send := func(peer *relayAttachmentHTTPTestPeer, packet map[string]any, code int, response any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, packet), code, response)
	}
	request := map[string]any{"op": "requestSiblingConsent", "anchorDigest": anchorOffer.Digest,
		"attemptId": strings.Repeat("3", 64), "siblingDeviceId": sibling.DeviceID, "replaceDigest": ""}
	list := map[string]any{"op": "listSiblingConsentRequests"}
	type pendingList struct{ Items []relaySiblingInvitation }
	expectList := func(peer *relayAttachmentHTTPTestPeer, count int) []relaySiblingInvitation {
		t.Helper()
		var pending pendingList
		send(peer, list, http.StatusOK, &pending)
		if pending.Items == nil || len(pending.Items) != count {
			t.Fatalf("invitation count = %d, want %d", len(pending.Items), count)
		}
		return pending.Items
	}
	send(disabledPeer, request, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(disabledPeer.credential)
	limitedPeer := open(dial, sibling, relayDirectReceive, "1")
	send(originalPeer, request, http.StatusForbidden, nil)
	send(limitedPeer, list, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(limitedPeer.credential)
	var pending relaySiblingCollectionReply
	send(retainedPeer, request, http.StatusOK, &pending)
	if pending.State != "pending" || pending.ExpiresAtMS <= fixture.now.UnixMilli() || pending.relayDirectConsentIssueReply != nil {
		t.Fatal("first actor did not receive an inert pending state only")
	}
	transitions := host.transitions
	var pendingAgain relaySiblingCollectionReply
	send(retainedPeer, request, http.StatusOK, &pendingAgain)
	if pendingAgain != pending || host.transitions != transitions {
		t.Fatal("exact repeat changed pending state or prepared a new Host operation")
	}
	expectList(retainedPeer, 0)
	expectList(originalPeer, 0)
	invitation := expectList(siblingPeer, 1)[0]
	if invitation.AttemptID != request["attemptId"] || invitation.PeerDeviceID != retained.Device.DeviceID ||
		invitation.PeerProfileID != retained.Device.ProfileID || invitation.ExpiresAtMS != pending.ExpiresAtMS {
		t.Fatal("signed addressed invitation did not match retained actor")
	}
	accept := map[string]any{"op": "acceptSiblingConsent", "attemptId": invitation.AttemptID, "ticket": invitation.Ticket}
	send(retainedPeer, accept, http.StatusForbidden, nil)
	send(originalPeer, accept, http.StatusForbidden, nil)
	wrong := map[string]any{"op": "acceptSiblingConsent", "attemptId": invitation.AttemptID, "ticket": strings.Repeat("d", 64)}
	send(siblingPeer, wrong, http.StatusForbidden, nil)

	// Advance through the exact invite deadline. A new ticket for the same
	// attempt ID cannot make a saved old accept request valid again.
	fence := publisher.gate.runtime.store.relayEffectFence()
	fence.Lock()
	fixture.now = time.UnixMilli(invitation.ExpiresAtMS)
	fence.Unlock()
	send(siblingPeer, accept, http.StatusForbidden, nil)
	send(retainedPeer, request, http.StatusOK, &pending)
	refreshed := expectList(siblingPeer, 1)[0]
	if refreshed.Ticket == invitation.Ticket || refreshed.ExpiresAtMS <= invitation.ExpiresAtMS {
		t.Fatal("expired request did not receive distinct ticket and deadline")
	}
	send(siblingPeer, accept, http.StatusForbidden, nil)
	accept["ticket"] = refreshed.Ticket
	type readyView struct {
		State string
		relayDirectConsentIssueReply
	}
	var ready readyView
	send(siblingPeer, accept, http.StatusOK, &ready)
	if ready.State != "ready" || !validHexID(ready.Digest, 64) ||
		ready.PeerDeviceID != retained.Device.DeviceID || ready.RouteExpiresAtMS <= ready.ChallengeExpiresAtMS {
		t.Fatalf("target did not receive exact pending terms: %+v", ready)
	}
	expectList(siblingPeer, 0)
	var retainedReady readyView
	send(retainedPeer, request, http.StatusOK, &retainedReady)
	if retainedReady.State != "ready" || retainedReady.Digest != ready.Digest || retainedReady.PeerDeviceID != sibling.DeviceID {
		t.Fatal("retained actor did not recover the same exact offer")
	}
	oldDigest := ready.Digest
	fence.Lock()
	fixture.now = time.UnixMilli(ready.ChallengeExpiresAtMS)
	fence.Unlock()
	send(siblingPeer, accept, http.StatusForbidden, nil)
	send(retainedPeer, request, http.StatusOK, &pending)
	if pending.State != "pending" {
		t.Fatal("expired unconfirmed offer did not return to pending")
	}
	renewed := expectList(siblingPeer, 1)[0]
	if renewed.Ticket == refreshed.Ticket {
		t.Fatal("reissued collection reused the previous ticket")
	}
	send(siblingPeer, accept, http.StatusForbidden, nil)
	send(retainedPeer, map[string]any{"op": "confirmDirectConsent", "digest": oldDigest}, http.StatusForbidden, nil)
	accept["ticket"] = renewed.Ticket
	send(siblingPeer, accept, http.StatusOK, &ready)
	if ready.State != "ready" || ready.Digest == oldDigest {
		t.Fatal("reissued collection did not produce a distinct offer")
	}
	digest := map[string]any{"op": "lookupDirectConsent", "digest": ready.Digest}
	var status relayDirectConsentHTTPStatus
	send(siblingPeer, digest, http.StatusOK, &status)
	if status.Active {
		t.Fatal("collection alone activated an ordinary route")
	}
	confirm := map[string]any{"op": "confirmDirectConsent", "digest": ready.Digest}
	var done struct{ Committed bool }
	send(retainedPeer, confirm, http.StatusOK, &done)
	if done.Committed {
		t.Fatal("one consent half activated an ordinary route")
	}
	send(siblingPeer, confirm, http.StatusOK, &done)
	send(siblingPeer, digest, http.StatusOK, &status)
	if !done.Committed || !status.Active || status.SendRevision != 1 || status.ReceiveRevision != 1 {
		t.Fatal("both exact confirmations did not activate the new route")
	}
}
