//go:build linux || windows

package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayDirectConsentUsesLiveTLSDeviceSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	publisher, terms, host, fixture := newDirectConsentPublisherFixture(t)
	pair := terms.pair()
	first, second := terms.route.First, terms.route.Second
	publisher.gate.runtime = fixture.runtime(t, relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		scope relaypolicy.FriendCodeScope, claim relaySessionClaim, scopes relayRequestScope, now time.Time) (relayRosterSessionWindow, error) {
		var grant string
		switch claim.ProfileID {
		case first.Device.ProfileID:
			grant = first.GrantID
		case second.Device.ProfileID:
			grant = second.GrantID
		default:
			return relayRosterSessionWindow{}, errRelaySessionDenied
		}
		return relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, GrantID: grant,
			Allowed: relayDirectConsentSessionScopes, ExpiresMS: now.Add(time.Minute).UnixMilli()}, nil
	}))
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: &relayDeviceMailboxTestBroker{}, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2}}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	keyFor := func(deviceID string) ed25519.PrivateKey {
		t.Helper()
		for _, seed := range []byte{71, 72, 73} {
			key := newTestMemberSigner(seed).device
			if publicKeyID(key.Public().(ed25519.PublicKey)) == deviceID {
				return key
			}
		}
		t.Fatalf("missing synthetic key for device %s", deviceID)
		return nil
	}
	type connection struct {
		peer    *relayAttachmentHTTPTestPeer
		binding [32]byte
	}
	open := func(device relayDirectRoutePairDevice, scopes relayRequestScope) connection {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID, scopes, keyFor(device.DeviceID), "")
		binding, err := relayConnectionBinding(peer.connection)
		if err != nil {
			t.Fatal(err)
		}
		return connection{peer, binding}
	}
	left, right := open(pair.first, relayDirectConsentSessionScopes), open(pair.second, relayDirectConsentSessionScopes)
	sibling := open(relayDirectRoutePairDevice{ProfileID: fixture.permission.RecipientID, DeviceID: fixture.sibling}, relayDirectConsentSessionScopes)
	limited := open(pair.first, relayDirectSend)
	denied := func(actor relayDirectRoutePairDevice, binding [32]byte, credential string) {
		t.Helper()
		if ok, err := publisher.confirmDeviceSession(ctx, terms, actor, binding, credential); ok || !errors.Is(err, errRelayDirectRouteDenied) {
			t.Fatalf("unauthorized control request = %t, %v", ok, err)
		}
	}
	denied(pair.first, right.binding, left.peer.credential)
	denied(pair.first, limited.binding, limited.peer.credential)
	denied(pair.first, sibling.binding, sibling.peer.credential)
	denied(pair.second, sibling.binding, sibling.peer.credential)
	if err := publisher.invalidateDeviceSession(ctx, pair, 0, strings.Repeat("9", 64), sibling.binding, sibling.peer.credential); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("sibling used its valid session for a different device pair: %v", err)
	}
	if host.transitions != 0 {
		t.Fatalf("denied requests changed host authority: %d transitions", host.transitions)
	}
	// Existing mailbox credentials authenticate the isolated control adapter,
	// while an actual mailbox request still cannot invoke that adapter.
	readRelayAttachmentHTTPTestResponse(t, limited.peer.post(t, ctx, map[string]any{"op": "confirmDirectConsent"}), http.StatusForbidden, nil)
	packet := map[string]any{"op": "submit", "recipientId": pair.second.ProfileID, "recipientDeviceId": pair.second.DeviceID,
		"envelopeId": strings.Repeat("7", 64), "expiresAtMs": fixture.now.Add(15 * time.Second).UnixMilli(),
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque isolated test envelope"))}
	if ok, err := publisher.confirmDeviceSession(ctx, terms, pair.first, left.binding, left.peer.credential); ok || err != nil {
		t.Fatalf("first TLS-authenticated consent = %t, %v", ok, err)
	}
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, packet), http.StatusForbidden, nil)
	denied(pair.second, left.binding, left.peer.credential)
	if ok, err := publisher.confirmDeviceSession(ctx, terms, pair.second, right.binding, right.peer.credential); !ok || err != nil {
		t.Fatalf("second TLS-authenticated consent = %t, %v", ok, err)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{1, 1})
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, packet), http.StatusOK, nil)
	if _, err := publisher.gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, fixture.now, relaypolicy.Revocation{GrantID: second.GrantID})
	}); err != nil {
		t.Fatal(err)
	}
	denied(pair.second, right.binding, right.peer.credential)
	if err := publisher.invalidateDeviceSession(ctx, pair, 0, strings.Repeat("e", 64), left.binding, left.peer.credential); err != nil {
		t.Fatalf("currently admitted endpoint could not close the pair: %v", err)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{})
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, packet), http.StatusForbidden, nil)
}
