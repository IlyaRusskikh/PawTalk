//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDirectConsentSignalIdentitySignedTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	publisher, terms, host, fixture := newDirectConsentSessionTestFixture(t)
	first, second := terms.route.First, terms.route.Second
	offer := testDirectConsentOffer(t, publisher, terms)
	changeTestDirectConsentOffer(t, publisher, fixture, offer, strings.Repeat("d", 64))
	mailbox := relayDeviceMailbox{gate: publisher.gate, authorize: authorizeStoredRelayDirectRoute,
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits, maxOffers: 1}}
	disabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	policy := *mailbox.directConsent
	policy.signalIdentity = true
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
		if got := headers.Get("PawTalk-Consent-Signal-Identity"); got != capability {
			t.Fatalf("consent Signal identity capability = %q, want %q", got, capability)
		}
		return peer
	}
	send := func(peer *relayAttachmentHTTPTestPeer, request map[string]any, code int, response any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, request), code, response)
	}
	lookup := map[string]any{"op": "getConsentSignalIdentity", "digest": offer.Digest}
	off := open(disabled, first.Device, relayDirectConsentSessionScopes, "")
	send(off, lookup, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(off.credential)
	limited := open(dial, first.Device, relayDirectReceive, "1")
	send(limited, lookup, http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(limited.credential)

	left := open(dial, first.Device, relayDirectConsentSessionScopes, "1")
	right := open(dial, second.Device, relayDirectConsentSessionScopes, "1")
	foreign := open(dial, relayDirectRoutePairDevice{ProfileID: fixture.permission.RecipientID, DeviceID: fixture.sibling},
		relayDirectConsentSessionScopes, "1")
	publish := func(peer *relayAttachmentHTTPTestPeer, actor relayDirectRoutePairParticipant, marker byte) relaySignalIdentityProof {
		t.Helper()
		signalKey := b64.EncodeToString(append([]byte{5}, bytes.Repeat([]byte{marker}, 32)...))
		frame, err := signatureFrame(relaySignalIdentityDomain, "1", actor.Device.ProfileID, actor.Device.DeviceID, actor.RosterHead, signalKey)
		if err != nil {
			t.Fatal(err)
		}
		signature := b64.EncodeToString(ed25519.Sign(directConsentTestDeviceKey(t, actor.Device.DeviceID), frame))
		send(peer, map[string]any{"op": "publishIdentity", "rosterHead": actor.RosterHead,
			"signalPublicKey": signalKey, "signature": signature}, http.StatusOK, nil)
		return relaySignalIdentityProof{1, actor.Device.ProfileID, actor.Device.DeviceID, actor.RosterHead, signalKey, signature}
	}
	leftProof := publish(left, first, 1)
	send(right, lookup, http.StatusForbidden, nil)
	confirmation := map[string]any{"op": "confirmDirectConsent", "digest": offer.Digest}
	var confirmed struct{ Committed bool }
	send(left, confirmation, http.StatusOK, &confirmed)
	if confirmed.Committed {
		t.Fatal("one half activated the route")
	}
	send(right, lookup, http.StatusForbidden, nil)
	send(right, confirmation, http.StatusOK, &confirmed)
	if !confirmed.Committed {
		t.Fatal("both exact device confirmations did not activate the route")
	}
	send(left, lookup, http.StatusForbidden, nil) // Peer has not published a proof.
	rightProof := publish(right, second, 2)
	transitions := host.transitions
	check := func(peer *relayAttachmentHTTPTestPeer, want relaySignalIdentityProof) {
		t.Helper()
		var reply struct{ Proof relaySignalIdentityProof }
		send(peer, lookup, http.StatusOK, &reply)
		if reply.Proof != want {
			t.Fatalf("exact peer proof mismatch: device=%s", reply.Proof.DeviceID)
		}
	}
	check(left, rightProof)
	check(right, leftProof)
	// Keep the active route but corrupt the stored signed identity. The
	// database locator alone must never be treated as proof of the key.
	if _, err := fixture.store.db.ExecContext(ctx, `UPDATE main.relay_signal_identities SET signature=?
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=?`,
		leftProof.Signature, fixture.scope.RelayID, fixture.scope.GenerationID, second.Device.ProfileID, second.Device.DeviceID); err != nil {
		t.Fatal(err)
	}
	send(left, lookup, http.StatusForbidden, nil)
	if _, err := fixture.store.db.ExecContext(ctx, `UPDATE main.relay_signal_identities SET signature=?
		WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=?`,
		rightProof.Signature, fixture.scope.RelayID, fixture.scope.GenerationID, second.Device.ProfileID, second.Device.DeviceID); err != nil {
		t.Fatal(err)
	}
	check(left, rightProof)
	send(foreign, lookup, http.StatusForbidden, nil)
	send(left, map[string]any{"op": "getConsentSignalIdentity", "digest": strings.Repeat("f", 64)}, http.StatusForbidden, nil)
	send(left, map[string]any{"op": "getIdentity", "senderId": second.Device.ProfileID,
		"senderDeviceId": second.Device.DeviceID, "envelopeId": strings.Repeat("2", 64)}, http.StatusForbidden, nil)
	fence := fixture.store.relayEffectFence()
	fence.Lock()
	publisher.gate.runtime.limits.SessionTTL = time.Second
	fence.Unlock()
	edge := mailbox
	checked := 0
	edge.authorize = func(ctx context.Context, tx membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		address relaypolicy.DeviceEnvelopeAddress, now time.Time,
	) (relayDirectRouteWindow, error) {
		window, err := authorizeStoredRelayDirectRoute(ctx, tx, scope, address, now)
		checked++
		if checked == 2 {
			// The request authenticated successfully, then its caller's
			// session expired while both route directions were inspected.
			fixture.now = fixture.now.Add(time.Second)
		}
		return window, err
	}
	edgeDial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(edge, 4))
	expired := open(edgeDial, first.Device, relayDirectConsentSessionScopes, "1")
	send(expired, lookup, http.StatusForbidden, nil)
	fence.Lock()
	if checked != 2 {
		t.Error("expiry case did not inspect both live route directions")
	}
	fence.Unlock()
	if host.transitions != transitions {
		t.Fatal("identity lookups changed Host authority")
	}
	send(right, map[string]any{"op": "invalidateDirectConsent", "digest": offer.Digest,
		"requestId": strings.Repeat("9", 64)}, http.StatusOK, nil)
	send(left, lookup, http.StatusForbidden, nil)
	send(right, lookup, http.StatusForbidden, nil)
	send(foreign, map[string]any{"op": "getConsentSignalIdentity", "digest": offer.Digest,
		"senderDeviceId": first.Device.DeviceID}, http.StatusForbidden, nil)
}
