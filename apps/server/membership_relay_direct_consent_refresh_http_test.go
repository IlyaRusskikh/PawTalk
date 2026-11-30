//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDirectConsentRefreshHTTPBilateralSignedTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	publisher, anchor, host, fixture := newDirectConsentSessionTestFixture(t)
	original := testDirectConsentOffer(t, publisher, anchor)
	changeTestDirectConsentOffer(t, publisher, fixture, original, strings.Repeat("c", 64))
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: &relayDeviceMailboxTestBroker{},
		authorize: authorizeConsentManagedRelayDirectRoute(publisher.limits.policy), maxTTL: time.Minute,
		limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2}}
	mailbox.directConsent = &relayDirectConsentHTTPPolicy{limits: publisher.limits, issued: func(
		context.Context, *sql.Tx, relayDirectRoutePairParticipant, string,
	) (relayDirectConsentTerms, bool) {
		return anchor, true
	}}
	legacy := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	mailbox.directConsent = &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 4}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer, device relayDirectRoutePairDevice,
		scopes relayRequestScope, wantCapability string,
	) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID, scopes,
			directConsentTestDeviceKey(t, device.DeviceID), "")
		if got := headers.Get("PawTalk-Direct-Consent-Refresh"); got != wantCapability {
			t.Fatalf("refresh capability = %q, want %q", got, wantCapability)
		}
		if got := headers.Get("PawTalk-Direct-Consent-Refresh-Roster"); got != wantCapability {
			t.Fatalf("refresh roster capability = %q, want %q", got, wantCapability)
		}
		return peer
	}
	send := func(peer *relayAttachmentHTTPTestPeer, packet map[string]any, code int, response any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, packet), code, response)
	}
	expectConfirm := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, committed bool) {
		t.Helper()
		var result map[string]bool
		send(peer, request, http.StatusOK, &result)
		if got, ok := result["committed"]; !ok || got != committed || len(result) != 1 {
			t.Fatalf("confirmation = %+v, want committed=%t", result, committed)
		}
	}
	changed, retained := anchor.route.First.Device, anchor.route.Second.Device
	if changed.ProfileID != fixture.permission.RecipientID {
		changed, retained = retained, changed
	}
	known, err := loadRelayRoster(ctx, fixture.store.db, fixture.scope, changed.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	otherRoster, err := loadRelayRoster(ctx, fixture.store.db, fixture.scope, retained.ProfileID)
	if err != nil {
		t.Fatal(err)
	}
	discover := func(digest string, revision int64, head string) map[string]any {
		return map[string]any{"op": "getDirectConsentRefreshRoster", "digest": digest, "knownRevision": revision, "knownHead": head}
	}
	checkDiscovery := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, terminal string, history ...string) {
		t.Helper()
		var reply relayDirectConsentRefreshRosterReply
		send(peer, request, http.StatusOK, &reply)
		if got := verifiedTestRelayRoster(t, reply.Roster).head; got != terminal || reply.Chain == nil || len(reply.Chain) != len(history) {
			t.Fatalf("discovery response = %s with %d history proofs, want %s with %d", got, len(reply.Chain), terminal, len(history))
		}
		for index, want := range history {
			if got := verifiedTestRelayRoster(t, reply.Chain[index]).head; got != want {
				t.Fatalf("history proof %d = %s, want %s", index, got, want)
			}
		}
	}
	disabled := open(legacy, changed, relayDirectConsentSessionScopes, "")
	stale := open(dial, changed, relayDirectConsentSessionScopes, "1")
	other := open(dial, retained, relayDirectConsentSessionScopes, "1")
	oldConfirm := map[string]any{"op": "confirmDirectConsent", "digest": original.Digest}
	expectConfirm(stale, oldConfirm, false)
	expectConfirm(other, oldConfirm, true)
	packet := map[string]any{"op": "submit", "recipientId": changed.ProfileID, "recipientDeviceId": changed.DeviceID,
		"envelopeId": strings.Repeat("7", 64), "expiresAtMs": fixture.now.Add(15 * time.Second).UnixMilli(),
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque refresh test packet"))}
	oldLookup := map[string]any{"op": "lookupDirectConsent", "digest": original.Digest}
	var oldStatus relayDirectConsentHTTPStatus
	send(other, oldLookup, http.StatusOK, &oldStatus)
	if !oldStatus.Active || oldStatus.SendRevision != 1 || oldStatus.ReceiveRevision != 1 {
		t.Fatalf("original route was not active: %+v", oldStatus)
	}
	issue := map[string]any{"op": "issueDirectConsentRefresh", "digest": original.Digest}
	send(disabled, issue, http.StatusForbidden, nil)
	send(stale, issue, http.StatusForbidden, nil)
	send(disabled, discover(original.Digest, otherRoster.proof.Record.Revision, otherRoster.head), http.StatusForbidden, nil)
	checkDiscovery(other, discover(original.Digest, known.proof.Record.Revision, known.head), known.head)
	publisher.gate.runtime.discardCredential(disabled.credential)

	signer, siblingKeys := newTestMemberSigner(72), newTestMemberSigner(73)
	alternate := verifiedTestRelayRoster(t, signTestRelayRoster(t, signer.root, signer.device, known.verifiedRelayRoster,
		fixture.now.Add(time.Millisecond), siblingKeys.device))
	publishRoster := func(operation string, previous verifiedRelayRoster) verifiedRelayRoster {
		t.Helper()
		next := signTestRelayRoster(t, signer.root, signer.device, previous, fixture.now, siblingKeys.device)
		if _, err := publisher.gate.change(ctx, operation, func(ctx context.Context, tx *sql.Tx) error {
			decision, err := observeRelayRoster(ctx, tx, fixture.scope, changed.ProfileID, fixture.now, 15*time.Minute, 4, next,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil || decision != relayRosterAccepted {
				t.Fatalf("publish retained peer roster: decision=%q, err=%v", decision, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return verifiedTestRelayRoster(t, next)
	}
	intermediate := publishRoster(strings.Repeat("d", 64), known.verifiedRelayRoster)
	terminal := publishRoster(strings.Repeat("e", 64), intermediate)

	send(stale, discover(original.Digest, otherRoster.proof.Record.Revision, otherRoster.head), http.StatusForbidden, nil)
	send(stale, issue, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(stale.credential)
	send(other, oldLookup, http.StatusOK, &oldStatus)
	if oldStatus.Active {
		t.Fatalf("original route remained active after roster change: %+v", oldStatus)
	}
	send(other, packet, http.StatusForbidden, nil)
	fresh := open(dial, changed, relayDirectConsentSessionScopes, "1")
	sibling := open(dial, relayDirectRoutePairDevice{ProfileID: changed.ProfileID, DeviceID: fixture.sibling},
		relayDirectConsentSessionScopes, "1")
	send(sibling, issue, http.StatusForbidden, nil)
	fence := publisher.gate.runtime.store.relayEffectFence()
	fence.Lock()
	before := host.transitions
	fence.Unlock()
	request := discover(original.Digest, known.proof.Record.Revision, known.head)
	checkDiscovery(other, request, terminal.head, known.head, intermediate.head)
	checkDiscovery(other, discover(original.Digest, intermediate.proof.Record.Revision, intermediate.head), terminal.head, intermediate.head)
	checkDiscovery(other, discover(original.Digest, terminal.proof.Record.Revision, terminal.head), terminal.head)
	checkDiscovery(fresh, discover(original.Digest, otherRoster.proof.Record.Revision, otherRoster.head), otherRoster.head)
	send(sibling, discover(original.Digest, otherRoster.proof.Record.Revision, otherRoster.head), http.StatusForbidden, nil)
	send(other, discover(strings.Repeat("f", 64), known.proof.Record.Revision, known.head), http.StatusForbidden, nil)
	send(other, discover(original.Digest, alternate.proof.Record.Revision, alternate.head), http.StatusForbidden, nil)
	send(other, discover(original.Digest, terminal.proof.Record.Revision+1, terminal.head), http.StatusForbidden, nil)
	fence.Lock()
	after := host.transitions
	fence.Unlock()
	if after != before {
		t.Fatalf("roster discovery changed Host authority: %d -> %d", before, after)
	}
	var left, right relayDirectConsentRefreshIssueReply
	send(fresh, issue, http.StatusOK, &left)
	send(other, issue, http.StatusOK, &right)
	if left.Digest == original.Digest || !validHexID(left.Digest, 64) || left.Digest != right.Digest ||
		left.PeerDeviceID != retained.DeviceID || right.PeerDeviceID != changed.DeviceID ||
		left.LocalRosterHead != terminal.head || left.PeerRosterHead != otherRoster.head ||
		right.LocalRosterHead != otherRoster.head || right.PeerRosterHead != terminal.head ||
		left.ChallengeExpiresAtMS != right.ChallengeExpiresAtMS || left.ChallengeExpiresAtMS <= fixture.now.UnixMilli() ||
		left.RouteExpiresAtMS <= left.ChallengeExpiresAtMS || left.RouteExpiresAtMS > anchor.route.ExpiresAtMS {
		t.Fatalf("unexpected offered refresh: left=%+v, right=%+v", left, right)
	}
	lookup := map[string]any{"op": "lookupDirectConsent", "digest": left.Digest}
	checkRoute := func(active bool) {
		t.Helper()
		var status relayDirectConsentHTTPStatus
		send(fresh, lookup, http.StatusOK, &status)
		if status.Active != active || active && (status.SendRevision != 2 || status.ReceiveRevision != 2) {
			t.Fatalf("route result = %+v, want active=%t on revision 2", status, active)
		}
	}
	checkRoute(false)
	send(other, map[string]any{"op": "confirmDirectConsent", "digest": left.Digest}, http.StatusForbidden, nil)
	send(other, map[string]any{"op": "confirmDirectConsentRefresh", "digest": left.Digest,
		"anchorDigest": strings.Repeat("f", 64)}, http.StatusForbidden, nil)
	confirm := map[string]any{"op": "confirmDirectConsentRefresh", "digest": left.Digest, "anchorDigest": original.Digest}
	send(sibling, confirm, http.StatusForbidden, nil)
	malformed := open(dial, retained, relayDirectConsentSessionScopes, "1")
	send(malformed, map[string]any{"op": "confirmDirectConsentRefresh", "digest": left.Digest}, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(malformed.credential)
	expectConfirm(other, confirm, false)
	expectConfirm(other, confirm, false)
	checkRoute(false)
	send(other, packet, http.StatusForbidden, nil)
	expectConfirm(fresh, confirm, true)
	expectConfirm(fresh, confirm, true)
	checkRoute(true)
	send(other, packet, http.StatusOK, nil)

	renewedDiscovery := discover(left.Digest, terminal.proof.Record.Revision, terminal.head)
	checkDiscovery(other, renewedDiscovery, terminal.head)
	revoke := map[string]any{"op": "invalidateDirectConsent", "digest": left.Digest, "requestId": strings.Repeat("8", 64)}
	send(fresh, revoke, http.StatusOK, nil)
	checkRoute(false)
	send(other, packet, http.StatusForbidden, nil)
	send(other, confirm, http.StatusForbidden, nil)
	send(other, issue, http.StatusForbidden, nil)
	send(other, renewedDiscovery, http.StatusForbidden, nil)
}
