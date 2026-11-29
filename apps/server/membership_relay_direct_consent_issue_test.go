package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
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
	if bounded, err := prepare(requester, longer); err != nil || bounded.challengeExpires != now.Add(5*time.Second).UnixMilli() {
		t.Fatalf("offer was not bounded by the acknowledged response lifetime: %d, %v", bounded.challengeExpires, err)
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

func testIssueConsentHTTPFromSettledContact(t *testing.T, ctx context.Context, fixture *relaySessionTestFixture, mailbox relayDeviceMailbox,
	key relaypolicy.FriendRequestInboxKey, requester, responder relayDirectRoutePairDevice,
) {
	t.Helper()
	gate := mailbox.gate
	_, err := gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		now := gate.clock()
		record, _, err := relaypolicy.ReserveFriendResolution(ctx, tx, fixture.scope, now, key, mailbox.friendRequests.limits,
			fixture.now.Add(25*time.Second), []byte("opaque acknowledged response"))
		if err != nil {
			return err
		}
		if err := relaypolicy.RecordFriendResolutionPublication(ctx, tx, fixture.scope, key, record, 42); err != nil {
			return err
		}
		_, err = relaypolicy.AcknowledgeFriendResolution(ctx, tx, fixture.scope, now, key, record.Digest)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	mailbox.directConsent = &relayDirectConsentHTTPPolicy{maxOffers: 2, limits: relayDirectConsentLimits{
		maxPairs: 2, challengeTTL: 10 * time.Second, maxLease: time.Minute, policy: strings.Repeat("a", 64),
	}}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	open := func(device relayDirectRoutePairDevice, seed byte) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture}
		headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID,
			relayDirectConsentSessionScopes, newTestMemberSigner(seed).device, "")
		if headers.Get("PawTalk-Direct-Consent-Issue") != "1" {
			t.Fatal("missing durable issuer capability")
		}
		return peer
	}
	left, right := open(requester, 61), open(responder, 62)
	issue := map[string]any{"op": "issueDirectConsent", "requesterId": key.RequesterID, "requestId": key.RequestID,
		"includeRouteExpiry": true}
	issueFor := func(session *relayAttachmentHTTPTestPeer, expectedPeer relayDirectRoutePairDevice) relayDirectConsentIssueReply {
		t.Helper()
		var offer relayDirectConsentIssueReply
		readRelayAttachmentHTTPTestResponse(t, session.post(t, ctx, issue), http.StatusOK, &offer)
		if !validHexID(offer.Digest, 64) || offer.PeerProfileID != expectedPeer.ProfileID || offer.PeerDeviceID != expectedPeer.DeviceID ||
			offer.ChallengeExpiresAtMS <= 0 || offer.RouteExpiresAtMS <= offer.ChallengeExpiresAtMS {
			t.Fatalf("wrong exact device on issue: %+v", offer)
		}
		return offer
	}
	first := issueFor(left, responder)
	second := issueFor(right, requester)
	if second.Digest != first.Digest || second.ChallengeExpiresAtMS != first.ChallengeExpiresAtMS ||
		second.RouteExpiresAtMS != first.RouteExpiresAtMS {
		t.Fatal("participants received different terms")
	}
	confirmed := map[string]any{"op": "confirmDirectConsent", "digest": first.Digest}
	var result map[string]bool
	readRelayAttachmentHTTPTestResponse(t, left.post(t, ctx, confirmed), http.StatusOK, &result)
	if result["committed"] {
		t.Fatal("one device opened the route")
	}
	readRelayAttachmentHTTPTestResponse(t, right.post(t, ctx, confirmed), http.StatusOK, &result)
	if !result["committed"] {
		t.Fatal("matching second device did not open the route")
	}
	gate.runtime.discardCredential(left.credential)
	left = open(requester, 61)
	if recovered := issueFor(left, responder); recovered != first {
		t.Fatal("new session did not recover the same stored offer")
	}
	legacy := map[string]any{"op": "issueDirectConsent", "requesterId": key.RequesterID, "requestId": key.RequestID}
	var legacyReply map[string]any
	readRelayAttachmentHTTPTestResponse(t, left.post(t, ctx, legacy), http.StatusOK, &legacyReply)
	if len(legacyReply) != 4 || legacyReply["digest"] != first.Digest || legacyReply["routeExpiresAtMs"] != nil {
		t.Fatal("legacy request did not receive the same offer in the exact legacy response shape")
	}
	testNodeReopensConsentOffer(t, ctx, fixture, mailbox, key, first.Digest, requester, responder)
	readRelayAttachmentHTTPTestResponse(t, left.post(t, ctx, map[string]any{
		"op": "invalidateDirectConsent", "digest": first.Digest, "requestId": strings.Repeat("e", 64),
	}), http.StatusOK, nil)
	readRelayAttachmentHTTPTestResponse(t, right.post(t, ctx, issue), http.StatusForbidden, nil)
}

func TestRelayDirectConsentRejectsNonOptInRouteExpiryFlag(t *testing.T) {
	for _, flag := range []string{"false", "null", `"true"`, "1"} {
		_, err := readRelayMailboxHTTPRequest(strings.NewReader(`{"op":"issueDirectConsent","requesterId":"x","requestId":"y","includeRouteExpiry":` + flag + `}`))
		if !errors.Is(err, errRelaySessionDenied) {
			t.Fatalf("route expiry flag %s unexpectedly parsed: %v", flag, err)
		}
	}
}

func TestRelayDirectConsentRevokesExpiredTermsWithExactReplay(t *testing.T) {
	publisher, terms, host, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	pair := terms.pair()
	first, second := directConsentTestActor(terms.route.First), directConsentTestActor(terms.route.Second)
	if committed, err := publisher.confirm(ctx, terms, pair.first, first); err != nil || committed {
		t.Fatalf("first confirmation committed=%t, err=%v", committed, err)
	}
	if committed, err := publisher.confirm(ctx, terms, pair.second, second); err != nil || !committed {
		t.Fatalf("second confirmation committed=%t, err=%v", committed, err)
	}
	fixture.now = time.UnixMilli(terms.route.ExpiresAtMS).Add(time.Millisecond)
	operation := strings.Repeat("e", 64)
	if err := publisher.invalidate(ctx, pair, terms.fence, operation, first); err != nil {
		t.Fatalf("expired permission could not be explicitly revoked: %v", err)
	}
	if err := publisher.invalidate(ctx, pair, terms.fence, operation, first); err != nil {
		t.Fatalf("exact invalidation replay failed: %v", err)
	}
	if err := publisher.invalidate(ctx, pair, terms.fence, operation, second); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("second actor replay on the old fence = %v", err)
	}
	if host.transitions != 6 {
		t.Fatalf("expected one revocation mutation and no replay mutations, transitions=%d", host.transitions)
	}
	tx := fixture.tx(t)
	defer tx.Rollback()
	routes, err := loadDirectRoutePair(ctx, tx, pair.scope, directRoutePairAddresses(pair.first, pair.second))
	if err != nil || !routes[0].Revoked || !routes[1].Revoked || routes[0].Revision != 2 || routes[1].Revision != 2 {
		t.Fatalf("expired permissions were not durably revoked in both directions: %+v, %v", routes, err)
	}
}

func TestRelayDirectConsentContactRequiresOriginalFence(t *testing.T) {
	ctx := t.Context()
	publisher, terms, _, _ := newDirectConsentPublisherFixture(t)
	pair := terms.pair()
	old := relaypolicy.FriendRequestInboxKey{RequesterID: pair.first.ProfileID, RequestID: strings.Repeat("a", 64)}
	newRequest := relaypolicy.FriendRequestEnvelope{RequesterID: pair.first.ProfileID, RequesterDeviceID: pair.first.DeviceID,
		RecipientID: pair.second.ProfileID, RecipientDeviceID: pair.second.DeviceID, RequestID: strings.Repeat("b", 64)}
	if err := publisher.invalidate(ctx, pair, 0, strings.Repeat("c", 64), directConsentTestActor(terms.route.First)); err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		return recordRelayDirectConsentContact(ctx, tx, pair.scope, newRequest)
	}); err != nil {
		t.Fatal(err)
	}
	if err := publisher.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := requireRelayDirectConsentContact(ctx, tx, pair, old, 1); !errors.Is(err, errRelayDirectRouteDenied) {
			t.Fatalf("old request crossed revocation fence: %v", err)
		}
		return requireRelayDirectConsentContact(ctx, tx, pair, relaypolicy.FriendRequestInboxKey{
			RequesterID: newRequest.RequesterID, RequestID: newRequest.RequestID,
		}, 1)
	}); err != nil {
		t.Fatal(err)
	}
}

func testNodeReopensConsentOffer(t *testing.T, ctx context.Context, fixture *relaySessionTestFixture, mailbox relayDeviceMailbox,
	key relaypolicy.FriendRequestInboxKey, digest string, requester, responder relayDirectRoutePairDevice,
) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	server, certificate := newRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	certDER := certificate.Certificate[0]
	pin := sha256.Sum256(certDER)
	tx := fixture.tx(t)
	defer tx.Rollback()
	device := func(participant relayDirectRoutePairDevice, seed byte) relayMailboxHTTPClientDevice {
		t.Helper()
		roster, err := loadRelayRoster(ctx, tx, fixture.scope, participant.ProfileID)
		if err != nil {
			t.Fatal(err)
		}
		privateKey, err := x509.MarshalPKCS8PrivateKey(newTestMemberSigner(seed).device)
		if err != nil {
			t.Fatal(err)
		}
		return relayMailboxHTTPClientDevice{Expected: relaySessionClientExpectation{
			RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
			ProfileID: participant.ProfileID, DeviceID: participant.DeviceID, RosterHead: roster.head,
			Scopes: relayDirectConsentSessionScopes, Fingerprint: hex.EncodeToString(pin[:]),
		}, DeviceKey: privateKey}
	}
	input, err := json.Marshal(map[string]any{
		"origin": server.URL, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})),
		"sender": device(requester, 61), "recipient": device(responder, 62),
		"directConsentOffer": map[string]any{"digest": digest,
			"request": map[string]string{"requesterId": key.RequesterID, "requestId": key.RequestID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, node, filepath.Join("..", "client", "windows", "tests", "dm-relay-mailbox-http-client.cjs"))
	hideWindow(command)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("PASS stored Relay consent offer recovered through both signed Node sessions")) {
		t.Fatalf("Node consent issue HTTPS: %v\n%s", err, output)
	}
}
