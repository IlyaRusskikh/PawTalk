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

func TestExpiredTemporarySiblingCollectionKeepsCurrentBilateralEvidence(t *testing.T) {
	ctx := t.Context()
	store := testMembershipStore(t)
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, relayDirectConsentSchema); err != nil {
		t.Fatal(err)
	}
	id := func(digit string) string { return strings.Repeat(digit, 64) }
	scope := relaypolicy.FriendCodeScope{RelayID: id("a"), GenerationID: id("b")}
	now := time.Unix(1_800_000_000, 0)
	expiredAt := now.Add(time.Second)
	initial := relaySiblingCollection{
		AttemptID: id("1"), Ticket: id("2"), AnchorDigest: id("3"),
		Retained: relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{ProfileID: id("4"), DeviceID: id("5")},
			GrantID: "retained", RosterHead: id("6")},
		Sibling:       relayDirectRoutePairDevice{ProfileID: id("7"), DeviceID: id("8")},
		SiblingRoster: id("9"), ExpiresAtMS: expiredAt.UnixMilli(), TemporaryWitnesses: &[3]int64{2, 1, 3},
	}
	if err := insertRelaySiblingCollection(ctx, tx, scope, initial, now, 1); err != nil {
		t.Fatal(err)
	}
	digest := id("d")
	if err := settleRelaySiblingCollection(ctx, tx, scope, initial, relayDirectConsentOffer{
		Digest: digest, Terms: relayDirectConsentTerms{route: relayVerifiedDirectRoutePairConsent{ExpiresAtMS: expiredAt.UnixMilli()}},
	}); err != nil {
		t.Fatal(err)
	}
	pair := relayDirectConsentPair{scope: scope, first: initial.Retained.Device, second: initial.Sibling}
	if err := saveRelayDirectConsent(ctx, tx, pair, relayDirectConsentRecord{digest: digest, challenge: id("e"),
		challengeEnds: expiredAt.UnixMilli(), confirmations: 3}, false, 1); err != nil {
		t.Fatal(err)
	}
	current := initial
	current.AttemptID, current.Ticket = id("f"), id("0")
	current.ExpiresAtMS = expiredAt.Add(time.Minute).UnixMilli()
	if err := insertRelaySiblingCollection(ctx, tx, scope, current, expiredAt, 1); err != nil {
		t.Fatalf("historical proof counted against the active limit: %v", err)
	}
	got, err := loadRelaySiblingCollection(ctx, tx, scope, initial.AttemptID)
	if err != nil || got.OfferDigest != digest || got.ExpiresAtMS != expiredAt.UnixMilli() ||
		!sameSiblingWitnesses(got.TemporaryWitnesses, initial.TemporaryWitnesses) {
		t.Fatalf("historical proof no longer matches the original authority: %v, %v", got, err)
	}
	if err := saveRelayDirectConsent(ctx, tx, pair, relayDirectConsentRecord{fence: 1, revocation: id("c")}, true, 1); err != nil {
		t.Fatal(err)
	}
	if err := pruneExpiredRelaySiblingCollections(ctx, tx, scope, expiredAt, true); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelaySiblingCollection(ctx, tx, scope, initial.AttemptID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked historical evidence survived pruning: %v", err)
	}
	if _, err := loadRelaySiblingCollection(ctx, tx, scope, current.AttemptID); err != nil {
		t.Fatalf("active collection was pruned: %v", err)
	}
}

func TestRelayDirectConsentSiblingCollectionSignedTLS(t *testing.T) {
	testRelayDirectConsentSiblingCollectionSignedTLS(t, false, false, "")
}

func TestRelayDirectConsentSiblingPreKeyClaimSignedTLS(t *testing.T) {
	testRelayDirectConsentSiblingCollectionSignedTLS(t, true, false, "")
}

func TestRelayDirectConsentSiblingReceiptSignedTLS(t *testing.T) {
	testRelayDirectConsentSiblingCollectionSignedTLS(t, true, true, "")
}

func TestRelayDirectConsentRefreshedReceiptSignedTLS(t *testing.T) {
	for _, check := range []string{"revoke", "expiry"} {
		t.Run(check, func(t *testing.T) {
			testRelayDirectConsentSiblingCollectionSignedTLS(t, true, true, check)
		})
	}
}

func testRelayDirectConsentSiblingCollectionSignedTLS(t *testing.T, claimPreKey, recoverReceipt bool, refreshCheck string) {
	t.Helper()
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
	siblingScopes := relayDirectConsentSessionScopes
	if claimPreKey {
		siblingScopes |= relayRequestReceive
		authorizer := publisher.gate.runtime.authorize
		publisher.gate.runtime.authorize = func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
			claim relaySessionClaim, required relayRequestScope, now time.Time,
		) (relaySessionAuthority, error) {
			if claim.ProfileID == sibling.ProfileID && claim.DeviceID == sibling.DeviceID {
				result, err := authorizer(ctx, tx, scope, claim, required&^relayRequestReceive, now)
				result.Allowed |= required & relayRequestReceive
				return result, err
			}
			return authorizer(ctx, tx, scope, claim, required, now)
		}
	}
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
	if refreshCheck != "" {
		mailbox.directConsent.maxOffers = 4
		mailbox.authorize = authorizeConsentManagedRelayDirectRoute(publisher.limits.policy)
	}
	dialDisabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	policy := *mailbox.directConsent
	policy.sibling = &relaySiblingConsentHTTPPolicy{maxCollections: 2, collectionTTL: 5 * time.Second}
	if claimPreKey {
		policy.consentPreKey = true
		policy.consentReceipt = recoverReceipt
		mailbox.signalPreKeys = &relaySignalPreKeyPolicy{maxTotal: 2, maxPerDevice: 2}
	}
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
		wantPreKeyCapability := ""
		if claimPreKey && capability != "" {
			wantPreKeyCapability = "1"
		}
		if headers.Get("PawTalk-Consent-PreKey") != wantPreKeyCapability {
			t.Fatal("unexpected consent-prekey capability")
		}
		wantReceiptCapability := ""
		if recoverReceipt && capability != "" {
			wantReceiptCapability = "1"
		}
		if headers.Get("PawTalk-Refreshed-Consent-Receipt") != wantReceiptCapability {
			t.Fatal("unexpected refreshed consent-receipt capability")
		}
		if headers.Get("PawTalk-Consent-Receipt") != wantReceiptCapability {
			t.Fatal("unexpected consent-receipt capability")
		}
		if len(headers.Values("PawTalk-Temporary-Sibling-Receipt")) != 0 {
			t.Fatal("persistent consent advertised temporary sibling receipt replay")
		}
		if len(headers.Values("PawTalk-Temporary-Sibling-Reactivation")) != 0 {
			t.Fatal("persistent consent advertised temporary sibling reactivation")
		}
		return peer
	}
	retainedPeer := open(dial, retained.Device, relayDirectConsentSessionScopes, "1")
	siblingPeer := open(dial, sibling, siblingScopes, "1")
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
	if claimPreKey {
		send(retainedPeer, map[string]any{"op": "claimConsentPreKey", "digest": ready.Digest,
			"attemptId": strings.Repeat("c", 64)}, http.StatusForbidden, nil)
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
	if claimPreKey {
		var withRefresh func([]byte)
		if refreshCheck != "" {
			withRefresh = func(ciphertext []byte) {
				exerciseRefreshedConsentReceiptTLS(t, ctx, publisher, fixture, host, retainedPeer, siblingPeer,
					originalPeer, sibling, ready.Digest, anchorOffer.Digest, renewed.AttemptID, ciphertext, refreshCheck,
					func(device relayDirectRoutePairDevice, scopes relayRequestScope) *relayAttachmentHTTPTestPeer {
						return open(dial, device, scopes, "1")
					})
			}
		}
		exerciseRelaySiblingPreKeyClaim(t, ctx, fixture, host, retainedPeer, siblingPeer, originalPeer,
			sibling, original.RosterHead, ready.Digest, anchorOffer.Digest, refreshed.AttemptID, recoverReceipt, withRefresh)
	}
}
