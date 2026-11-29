//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func newDirectConsentSessionTestFixture(t *testing.T) (relayDirectConsentPublisher, relayDirectConsentTerms, *directConsentHostFixture, *relayDirectRouteTestFixture) {
	t.Helper()
	publisher, terms, host, fixture := newDirectConsentPublisherFixture(t)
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
	return publisher, terms, host, fixture
}

func directConsentTestDeviceKey(t *testing.T, deviceID string) ed25519.PrivateKey {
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

func TestRelayDirectConsentUsesLiveTLSDeviceSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	publisher, terms, host, fixture := newDirectConsentSessionTestFixture(t)
	pair := terms.pair()
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: &relayDeviceMailboxTestBroker{}, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2}}
	disabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := strings.Repeat("8", 64)
	lookupCount := 0
	mailbox.directConsent = &relayDirectConsentHTTPPolicy{limits: publisher.limits,
		issued: func(_ context.Context, actor relayDirectRoutePairParticipant, lookup string) (relayDirectConsentTerms, bool) {
			lookupCount++
			// Inject an inconsistent issuer lookup to exercise digest validation.
			return terms, (actor.Device == pair.first || actor.Device == pair.second) && (lookup == digest || lookup == mismatched)
		}}
	enabled := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	type connection struct {
		peer    *relayAttachmentHTTPTestPeer
		binding [32]byte
	}
	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer,
		device relayDirectRoutePairDevice, scopes relayRequestScope, wantCapability string) connection {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID, scopes,
			directConsentTestDeviceKey(t, device.DeviceID), "")
		if headers.Get("PawTalk-Direct-Consent") != wantCapability {
			t.Fatal("mailbox returned unexpected direct consent capability")
		}
		binding, err := relayConnectionBinding(peer.connection)
		if err != nil {
			t.Fatal(err)
		}
		return connection{peer, binding}
	}
	confirmation := map[string]any{"op": "confirmDirectConsent", "digest": digest}
	off := open(disabled, pair.first, relayDirectConsentSessionScopes, "")
	readRelayAttachmentHTTPTestResponse(t, off.peer.post(t, ctx, confirmation), http.StatusForbidden, nil)
	publisher.gate.runtime.discardCredential(off.peer.credential)
	left := open(enabled, pair.first, relayDirectConsentSessionScopes, "1")
	right := open(enabled, pair.second, relayDirectConsentSessionScopes, "1")
	sibling := open(enabled, relayDirectRoutePairDevice{ProfileID: fixture.permission.RecipientID, DeviceID: fixture.sibling},
		relayDirectConsentSessionScopes, "1")
	limited := open(enabled, pair.first, relayDirectSend, "1")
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
	expectState := func(wantTransitions, wantLookups int) {
		t.Helper()
		fence := publisher.gate.runtime.store.relayEffectFence()
		fence.Lock()
		defer fence.Unlock()
		if host.transitions != wantTransitions || lookupCount != wantLookups {
			t.Fatalf("host transitions and issuer lookups = %d, %d; want %d, %d",
				host.transitions, lookupCount, wantTransitions, wantLookups)
		}
	}
	readRelayAttachmentHTTPTestResponse(t, limited.peer.post(t, ctx, confirmation), http.StatusForbidden, nil)
	rightCredential := right.peer.credential
	right.peer.credential = left.peer.credential
	readRelayAttachmentHTTPTestResponse(t, right.peer.post(t, ctx, confirmation), http.StatusForbidden, nil)
	right.peer.credential = rightCredential
	expectState(0, 0)
	readRelayAttachmentHTTPTestResponse(t, sibling.peer.post(t, ctx, confirmation), http.StatusForbidden, nil)
	for _, unknown := range []string{strings.Repeat("0", 64), mismatched} {
		readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, map[string]any{"op": "confirmDirectConsent", "digest": unknown}),
			http.StatusForbidden, nil)
	}
	expectState(0, 3)

	confirm := func(conn connection, want bool) {
		t.Helper()
		var result map[string]bool
		readRelayAttachmentHTTPTestResponse(t, conn.peer.post(t, ctx, confirmation), http.StatusOK, &result)
		if committed, ok := result["committed"]; !ok || committed != want || len(result) != 1 {
			t.Fatalf("unexpected consent response: %v", result)
		}
	}
	packet := map[string]any{"op": "submit", "recipientId": pair.second.ProfileID, "recipientDeviceId": pair.second.DeviceID,
		"envelopeId": strings.Repeat("7", 64), "expiresAtMs": fixture.now.Add(15 * time.Second).UnixMilli(),
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque isolated test envelope"))}
	confirm(left, false)
	confirm(left, false)
	expectState(2, 5)
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, packet), http.StatusForbidden, nil)
	denied(pair.second, left.binding, left.peer.credential)
	confirm(right, true)
	confirm(left, true)
	expectState(4, 7)
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{1, 1})
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, packet), http.StatusOK, nil)

	invalidation := map[string]any{"op": "invalidateDirectConsent", "digest": digest, "requestId": strings.Repeat("e", 64)}
	readRelayAttachmentHTTPTestResponse(t, sibling.peer.post(t, ctx, invalidation), http.StatusForbidden, nil)
	if _, err := publisher.gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, fixture.now, relaypolicy.Revocation{GrantID: terms.route.Second.GrantID})
	}); err != nil {
		t.Fatal(err)
	}
	denied(pair.second, right.binding, right.peer.credential)
	readRelayAttachmentHTTPTestResponse(t, right.peer.post(t, ctx, invalidation), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, invalidation), http.StatusOK, nil)
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, invalidation), http.StatusOK, nil)
	expectState(8, 10)
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{})
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, confirmation), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, left.peer.post(t, ctx, packet), http.StatusForbidden, nil)
}

func TestRelayDirectConsentNodeClientHTTPS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for the direct consent Client/Relay HTTPS fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	publisher, terms, host, fixture := newDirectConsentSessionTestFixture(t)
	publisher.gate.runtime.limits.ChallengeTTL = 5 * time.Second
	pair := terms.pair()
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	publications := 0
	broker := &relayDeviceMailboxTestBroker{}
	broker.beforePut = func() error {
		// The mailbox holds the authority fence here, after the reservation
		// writer closes. Both directions must already authorize delivery.
		tx, err := fixture.store.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for _, address := range directRoutePairAddresses(pair.first, pair.second) {
			window, err := authorizeStoredRelayDirectRoute(ctx, tx, pair.scope, address, fixture.now)
			if err != nil || window.Revision != 1 {
				return errors.New("publishing before both consent routes became current")
			}
		}
		publications++
		return nil
	}
	mailbox := relayDeviceMailbox{gate: publisher.gate, broker: broker, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits,
			issued: func(_ context.Context, actor relayDirectRoutePairParticipant, lookup string) (relayDirectConsentTerms, bool) {
				return terms, lookup == digest && (actor == terms.route.First || actor == terms.route.Second)
			}}}
	server, certificate := newRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	certDER := certificate.Certificate[0]
	pin := sha256.Sum256(certDER)
	device := func(participant relayDirectRoutePairParticipant) relayMailboxHTTPClientDevice {
		t.Helper()
		privateKey, err := x509.MarshalPKCS8PrivateKey(directConsentTestDeviceKey(t, participant.Device.DeviceID))
		if err != nil {
			t.Fatal(err)
		}
		return relayMailboxHTTPClientDevice{
			Expected: relaySessionClientExpectation{RelayID: pair.scope.RelayID, GenerationID: pair.scope.GenerationID,
				ProfileID: participant.Device.ProfileID, DeviceID: participant.Device.DeviceID, RosterHead: participant.RosterHead,
				Scopes: relayDirectConsentSessionScopes, Fingerprint: hex.EncodeToString(pin[:])},
			DeviceKey: privateKey,
		}
	}
	ciphertext := []byte("opaque buffered packet for Node direct consent fixture")
	input, err := json.Marshal(map[string]any{
		"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})),
		"fixtureClockMs": fixture.now.UnixMilli(), "directConsentDigest": digest,
		"sender": device(terms.route.First), "recipient": device(terms.route.Second),
		"ciphertext": ciphertext, "envelopeId": strings.Repeat("7", 64), "expiresAtMs": fixture.now.Add(15 * time.Second).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, node, filepath.Join("..", "client", "windows", "tests", "dm-relay-mailbox-http-client.cjs"))
	hideWindow(command)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	server.Close()
	if err != nil || !bytes.Contains(output, []byte("PASS bilateral Relay consent through the signed Node mailbox")) {
		t.Fatalf("Node consent HTTPS integration: %v\n%s", err, output)
	}
	t.Log(strings.TrimSpace(string(output)))
	if publications != 1 || host.transitions != 6 || broker.record == nil || !bytes.Equal(broker.bytes, ciphertext) {
		t.Fatalf("unexpected consent lifecycle: checkpoint transitions=%d, publications=%d", host.transitions, publications)
	}
	expectDirectConsentRoutes(t, publisher, pair, [2]int64{})
}
