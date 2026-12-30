//go:build linux || windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/access"
)

func TestTemporarySiblingConsentRequiresExactIndependentEnrollmentHTTPS(t *testing.T) {
	t.Run("established", func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, false, false, false, "", "", "") })
	t.Run("receipt", func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, false, false, true, "", "", "") })
	t.Run("anchor-lost-between-votes", func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, true, false, false, "", "", "") })
	t.Run("alternate", func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, false, true, false, "", "", "") })
	t.Run("expired-retained-vote", func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, false, false, false, "retained", "", "") })
	t.Run("expired-sibling-vote", func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, false, false, false, "sibling", "", "") })
}

func TestTemporarySiblingTextNativeElectronHTTPS(t *testing.T) {
	testTemporarySiblingConsentHTTPS(t, false, false, false, "", nativeRelayElectron(t), "")
}

func TestTemporarySiblingReactivationNativeElectronHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	for _, order := range []string{"contact-first", "sibling-first"} {
		t.Run(order, func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, false, false, false, "", electron, order) })
	}
}

func TestTemporarySiblingReactivationLostReceiptNativeElectronHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_TEMPORARY_SIBLING_RECEIPT_RECOVERY", "1")
	electron := nativeRelayElectron(t)
	for _, order := range []string{"contact-first", "sibling-first"} {
		t.Run(order, func(t *testing.T) { testTemporarySiblingConsentHTTPS(t, false, false, false, "", electron, order) })
	}
}

func testTemporarySiblingConsentHTTPS(t *testing.T, revokeBeforeCommit, alternate, exerciseReceipt bool, expireVote, electron, reactivationOrder string) {
	t.Helper()
	timeout := 30 * time.Second
	if expireVote != "" || exerciseReceipt {
		timeout = 90 * time.Second
	}
	if electron != "" {
		timeout = 105 * time.Second
	}
	if reactivationOrder != "" {
		timeout = 150 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	store := testMembershipStore(t)
	certificate, fingerprint, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldCommunity, retainedCommunity := newTestMemberSigner(126), newTestMemberSigner(127)
	siblingCommunity := newTestMemberSigner(128).device
	owner := protectedSelfhostOwner{ProfileKey: hex.EncodeToString(oldCommunity.root.Public().(ed25519.PublicKey)),
		DeviceKey: hex.EncodeToString(oldCommunity.device.Public().(ed25519.PublicKey)), AgreementKey: testRecipientKey(t, 11),
		Nickname: "Sibling fixture", DeviceLabel: "First"}
	pending, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	runtime, ready, err := pending.activate(ctx, store, signProtectedSelfhostFixture(t, pending.offer, fingerprint, owner.AgreementKey, oldCommunity))
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, secret := temporaryRelayFixtureBootstrap(t)
	relay, release, err := prepareTemporarySelfhostRelay(ctx, ctx, runtime, ready, bootstrap, temporaryRelayFixtureParent(t, bootstrap, secret))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	handler := restrictTemporarySelfhostRelay(protectedStandaloneHTTPHandler(runtime, config{}, nil, relay))
	trace := newTemporarySiblingNativeTrace()
	trace.reactivationOrder = reactivationOrder
	if electron != "" {
		handler = trace.wrap(handler)
	}
	server := httptest.NewUnstartedServer(handler)
	if address, ok := server.Listener.Addr().(*net.TCPAddr); !ok || !address.IP.IsLoopback() {
		server.Listener.Close()
		t.Fatal("temporary room qualification must listen on loopback only")
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	defer server.Close()
	client := selfhostPinnedClient(certificate.Leaf, fingerprint)
	defer client.CloseIdleConnections()
	request := func(method, path, token string, input any, status int, output any) {
		t.Helper()
		selfhostFixtureRequest(t, client, server.URL, method, path, token, input, status, output)
	}
	deviceID := func(key ed25519.PrivateKey) string { return publicKeyID(key.Public().(ed25519.PublicKey)) }
	signature := func(key ed25519.PrivateKey, frame []byte) string { return b64.EncodeToString(ed25519.Sign(key, frame)) }
	openCommunity := func(key ed25519.PrivateKey) protectedSessionReceipt {
		t.Helper()
		var challenge protectedSessionChallenge
		request(http.MethodGet, "/api/v3/session/challenge", "", nil, http.StatusOK, &challenge)
		device := deviceID(key)
		frame, err := signatureFrame("pawtalk-protected-session-v1", ready.ServerID, ready.CutoverDigest, ready.Binding, challenge.Nonce, device)
		if err != nil {
			t.Fatal(err)
		}
		var session protectedSessionReceipt
		request(http.MethodPost, "/api/v3/session/open", "", protectedSessionRequest{DeviceID: device, Nonce: challenge.Nonce,
			Signature: signature(key, frame)}, http.StatusCreated, &session)
		return session
	}
	originalSession := openCommunity(oldCommunity.device)
	inviteKey := newTestMemberSigner(129).device
	invite := access.InviteCreate{ID: strings.Repeat("3", 32), TokenHash: deviceID(inviteKey), PolicyDigest: ready.AnchorDigest}
	frame, err := protectedInvitationFrame(ready.ServerID, access.Principal{ProfileID: originalSession.ProfileID,
		DeviceID: originalSession.DeviceID}, invite, 1)
	if err != nil {
		t.Fatal(err)
	}
	invite.Signature = ed25519.Sign(oldCommunity.device, frame)
	request(http.MethodPost, "/api/v3/invites", originalSession.Token, invite, http.StatusOK, nil)
	redeem := access.InviteRedeem{InviteID: invite.ID, OperationID: strings.Repeat("4", 32), Nickname: "Retained device",
		InvitePublicKey:  b64.EncodeToString(inviteKey.Public().(ed25519.PublicKey)),
		ProfilePublicKey: b64.EncodeToString(retainedCommunity.root.Public().(ed25519.PublicKey)),
		DevicePublicKey:  b64.EncodeToString(retainedCommunity.device.Public().(ed25519.PublicKey)), AgreementKey: testRecipientKey(t, 31)}
	frame, err = protectedInviteRedemptionFrame(ready.ServerID, ready.CutoverDigest, redeem)
	if err != nil {
		t.Fatal(err)
	}
	redeem.ProfileSignature, redeem.DeviceSignature, redeem.InviteSignature = signature(retainedCommunity.root, frame),
		signature(retainedCommunity.device, frame), signature(inviteKey, frame)
	request(http.MethodPost, "/api/v3/invites/redeem", "", redeem, http.StatusOK, nil)
	retainedSession := openCommunity(retainedCommunity.device)
	bindTemporaryOwnDeviceHTTPSFixture(t, request, originalSession, oldCommunity.device, siblingCommunity)
	siblingSession := openCommunity(siblingCommunity)

	gate := relay.mailbox.gate
	var delayPrepare atomic.Bool
	if exerciseReceipt {
		transition := gate.transition
		gate.transition = func(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
			if request.Action == relayHostPrepare && delayPrepare.Load() {
				// Prove the offer remains identical when the wall clock advances
				// between the Host plan and the committing writer.
				time.Sleep(5 * time.Millisecond)
			}
			return transition(ctx, request)
		}
	}
	scope := gate.authority.scope
	retained, original := newTestMemberSigner(130), newTestMemberSigner(131)
	sibling := newTestMemberSigner(132).device
	retainedProof := signTestRelayRoster(t, retained.root, retained.device, verifiedRelayRoster{}, gate.clock())
	originalProof := signTestRelayRoster(t, original.root, original.device, verifiedRelayRoster{}, gate.clock(), sibling)
	retainedRoster, originalRoster := verifiedTestRelayRoster(t, retainedProof), verifiedTestRelayRoster(t, originalProof)
	grants := make(map[string]relayProtectedEnrollmentGrant)
	enroll := func(session protectedSessionReceipt, authorityKey, paw ed25519.PrivateKey, proof relayRosterProof,
		roster verifiedRelayRoster,
	) relayDirectRoutePairParticipant {
		t.Helper()
		device := deviceID(paw)
		var prepared struct{ Intent relayEnrollmentIntent }
		request(http.MethodPost, relayEnrollmentPreparePath, session.Token, map[string]string{"relayAudience": scope.RelayID,
			"relayGeneration": scope.GenerationID, "friendsProfileId": roster.profileID,
			"friendsDeviceId": device, "friendsRosterHead": roster.head}, http.StatusOK, &prepared)
		input, err := prepared.Intent.frame()
		if err != nil || prepared.Intent.CommunityDeviceID != session.DeviceID {
			t.Fatalf("fixture enrollment lost the exact Community device: %v", err)
		}
		var receipt relayProtectedEnrollmentGrant
		request(http.MethodPost, relayEnrollmentCommitPath, session.Token, map[string]any{"intent": prepared.Intent, "roster": proof,
			"communitySignature": signature(authorityKey, input), "friendsSignature": signature(paw, input)}, http.StatusOK, &receipt)
		grants[device] = receipt
		return relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{ProfileID: roster.profileID, DeviceID: device},
			GrantID: receipt.GrantID, RosterHead: roster.head}
	}
	retainedActor := enroll(retainedSession, retainedCommunity.device, retained.device, retainedProof, retainedRoster)
	originalActor := enroll(originalSession, oldCommunity.device, original.device, originalProof, originalRoster)
	dial := func() *relayAttachmentHTTPTestPeer {
		t.Helper()
		config := client.Transport.(*http.Transport).TLSClientConfig.Clone()
		config.ServerName, config.NextProtos = "127.0.0.1", []string{"http/1.1"}
		dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: config}
		connection, err := dialer.DialContext(ctx, "tcp4", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		secure := connection.(*tls.Conn)
		t.Cleanup(func() { _ = secure.Close() })
		deadline, _ := ctx.Deadline()
		if err := secure.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return &relayAttachmentHTTPTestPeer{connection: secure, reader: bufio.NewReader(secure), endpoint: server.URL + relayMailboxHTTPPath}
	}
	send := func(peer *relayAttachmentHTTPTestPeer, packet map[string]any, status int, result any) http.Header {
		t.Helper()
		response := peer.post(t, ctx, packet)
		if response.StatusCode != status {
			t.Logf("%s did not return the expected status", packet["op"])
		}
		return readRelayAttachmentHTTPTestResponse(t, response, status, result)
	}
	openMailboxWithScopes := func(actor relayDirectRoutePairParticipant, paw ed25519.PrivateKey, proof relayRosterProof,
		publish bool, scopes relayRequestScope,
	) *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial()
		binding, err := relayConnectionBinding(peer.connection)
		if err != nil {
			t.Fatal(err)
		}
		if publish {
			frame, err := relayRosterPublicationFrame(scope, actor.GrantID, actor.RosterHead, binding)
			if err != nil {
				t.Fatal(err)
			}
			send(peer, map[string]any{"op": "publishRoster", "grantId": actor.GrantID, "roster": proof, "signature": signature(paw, frame)},
				http.StatusOK, nil)
		}
		var begin struct{ Challenge relayDeviceChallenge }
		send(peer, map[string]any{"op": "begin", "profileId": actor.Device.ProfileID,
			"deviceId": actor.Device.DeviceID, "rosterHead": actor.RosterHead, "scopes": scopes}, http.StatusOK, &begin)
		challenge := relaySessionChallenge{Scope: scope, Claim: relaySessionClaim{ProfileID: actor.Device.ProfileID,
			DeviceID: actor.Device.DeviceID, RosterHead: actor.RosterHead, Scopes: scopes}, RuntimeID: begin.Challenge.RuntimeID,
			Nonce: begin.Challenge.Nonce, IssuedMS: begin.Challenge.IssuedMS, ExpiresMS: begin.Challenge.ExpiresMS, binding: binding}
		var finish struct{ Credential string }
		headers := send(peer, map[string]any{"op": "finish", "nonce": challenge.Nonce,
			"signature": signRelaySessionTestChallenge(t, challenge, paw)}, http.StatusOK, &finish)
		peer.credential = finish.Credential
		if headers.Get("PawTalk-Sibling-Consent") != "1" || headers.Get("PawTalk-Temporary-Sibling-Roster") != "1" {
			t.Fatal("temporary room did not advertise addressed sibling roster access")
		}
		if headers.Get("PawTalk-Temporary-Sibling-Receipt") != "1" {
			t.Fatal("temporary room did not advertise exact sibling receipt replay")
		}
		if headers.Get("PawTalk-Temporary-Sibling-Reactivation") != "1" {
			t.Fatal("temporary room did not advertise its protected successor exchange")
		}
		return peer
	}
	openMailbox := func(actor relayDirectRoutePairParticipant, paw ed25519.PrivateKey, proof relayRosterProof, publish bool) *relayAttachmentHTTPTestPeer {
		return openMailboxWithScopes(actor, paw, proof, publish, relayDirectConsentSessionScopes)
	}
	retainedPeer := openMailbox(retainedActor, retained.device, retainedProof, true)
	originalPeer := openMailbox(originalActor, original.device, originalProof, true)
	first, second := retainedActor, originalActor
	if first.Device.ProfileID > second.Device.ProfileID {
		first, second = second, first
	}
	at := gate.clock()
	duration := time.Minute
	if electron != "" {
		duration = 3 * time.Minute
	} else if exerciseReceipt {
		duration = 45 * time.Second
	}
	terms := relayDirectConsentTerms{route: relayVerifiedDirectRoutePairConsent{Scope: scope, First: first, Second: second,
		ExpiresAtMS: at.Add(duration).UnixMilli(), PolicyExpiresAtMS: at.Add(duration).UnixMilli()},
		challenge: strings.Repeat("5", 64), challengeExpires: at.Add(8 * time.Second).UnixMilli()}
	publisher := relayDirectConsentPublisher{gate: gate, limits: relay.mailbox.directConsent.limits}
	anchor := testDirectConsentOffer(t, publisher, terms)
	if _, err := gate.change(ctx, strings.Repeat("6", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := storeRelayDirectConsentOffer(ctx, tx, anchor.Key, terms, anchor.Digest, relay.mailbox.directConsent.maxOffers, gate.clock())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	confirm := func(peer *relayAttachmentHTTPTestPeer, operation, digest string, want bool) {
		t.Helper()
		var reply struct{ Committed bool }
		send(peer, map[string]any{"op": operation, "digest": digest}, http.StatusOK, &reply)
		if reply.Committed != want {
			t.Fatalf("consent commit = %t, want %t", reply.Committed, want)
		}
	}
	confirm(retainedPeer, "confirmDirectConsent", anchor.Digest, false)
	confirm(originalPeer, "confirmDirectConsent", anchor.Digest, true)
	if electron != "" {
		siblingActor := enroll(siblingSession, siblingCommunity, sibling, originalProof, originalRoster)
		siblingPeer := openMailbox(siblingActor, sibling, originalProof, false)
		approval := confirmTemporarySiblingFixtureOwnDevice(t, ctx, originalPeer, siblingPeer, original.device, sibling)
		var directAnchorStatus relayDirectConsentHTTPStatus
		send(retainedPeer, map[string]any{"op": "lookupDirectConsent", "digest": anchor.Digest}, http.StatusOK, &directAnchorStatus)
		if !directAnchorStatus.Active {
			t.Fatal("native fixture does not have a live initial C/P1 direct consent")
		}
		for _, peer := range []*relayAttachmentHTTPTestPeer{retainedPeer, originalPeer, siblingPeer} {
			gate.runtime.discardCredential(peer.credential)
			_ = peer.connection.Close()
		}
		actors := [3]temporarySiblingNativeParty{
			{signer: retained, proof: retainedProof, actor: retainedActor, community: retainedSession, grant: grants[retainedActor.Device.DeviceID]},
			{signer: original, proof: originalProof, actor: originalActor, community: originalSession, grant: grants[originalActor.Device.DeviceID]},
			{signer: testMemberSigner{root: original.root, device: sibling}, proof: originalProof, actor: siblingActor,
				community: siblingSession, grant: grants[siblingActor.Device.DeviceID]},
		}
		runTemporarySiblingNativeHTTPS(t, ctx, electron, server.URL, certificate, fingerprint, ready, relay,
			anchor.Digest, directAnchorStatus, approval, actors, trace)
		return
	}
	invitation := map[string]any{"op": "requestSiblingConsent", "anchorDigest": anchor.Digest, "attemptId": strings.Repeat("7", 64),
		"siblingDeviceId": deviceID(sibling), "replaceDigest": ""}
	send(retainedPeer, invitation, http.StatusForbidden, nil)
	send(retainedPeer, map[string]any{"op": "requestAlternateConsent", "anchorDigest": anchor.Digest,
		"attemptId": strings.Repeat("2", 64), "siblingDeviceId": deviceID(sibling)}, http.StatusForbidden, nil)
	listOp, acceptOp, confirmOp := "listSiblingConsentRequests", "acceptSiblingConsent", "confirmDirectConsent"
	if alternate {
		invitation["op"] = "requestAlternateConsent"
		delete(invitation, "replaceDigest")
		listOp, acceptOp, confirmOp = "listAlternateConsentRequests", "acceptAlternateConsent", "confirmAlternateConsent"
	}
	enroll(openCommunity(oldCommunity.device), oldCommunity.device, sibling, originalProof, originalRoster)
	send(retainedPeer, invitation, http.StatusForbidden, nil)
	siblingActor := enroll(siblingSession, siblingCommunity, sibling, originalProof, originalRoster)
	siblingPeer := openMailbox(siblingActor, sibling, originalProof, false)
	send(retainedPeer, invitation, http.StatusOK, nil)
	var listed struct{ Items []relaySiblingInvitation }
	send(siblingPeer, map[string]any{"op": listOp}, http.StatusOK, &listed)
	if len(listed.Items) != 1 || listed.Items[0].PeerDeviceID != retainedActor.Device.DeviceID {
		t.Fatal("exact enrolled sibling did not receive its invitation")
	}
	type readyView struct {
		State string
		relayDirectConsentIssueReply
	}
	var offer readyView
	send(siblingPeer, map[string]any{"op": acceptOp, "attemptId": listed.Items[0].AttemptID,
		"ticket": listed.Items[0].Ticket}, http.StatusOK, &offer)
	if offer.State != "ready" || !validHexID(offer.Digest, 64) {
		t.Fatal("exact sibling did not receive a consent offer")
	}
	discover := map[string]any{"op": "getTemporarySiblingConsentRoster", "digest": offer.Digest, "knownRevision": 0, "knownHead": ""}
	send(originalPeer, discover, http.StatusForbidden, nil)
	if alternate {
		send(siblingPeer, discover, http.StatusForbidden, nil)
	} else {
		var discovered relayDirectConsentRefreshRosterReply
		send(siblingPeer, discover, http.StatusOK, &discovered)
		if discovered.Roster.Root != retainedProof.Root || discovered.Roster.Record.Signature != retainedProof.Record.Signature ||
			discovered.Chain == nil || len(discovered.Chain) != 0 {
			t.Fatal("first-time sibling roster retrieval returned a different signed peer or unrequested chain")
		}
		discover["knownRevision"], discover["knownHead"] = 1, strings.Repeat("9", 64)
		send(siblingPeer, discover, http.StatusForbidden, nil)
	}
	if expireVote != "" {
		oldVote := siblingPeer
		if expireVote == "retained" {
			oldVote = retainedPeer
		}
		confirm(oldVote, confirmOp, offer.Digest, false)
		var before readyView
		send(retainedPeer, invitation, http.StatusOK, &before)
		if before.State != "ready" || before.Digest != offer.Digest {
			t.Fatal("live vote lost its offer before the deadline")
		}
		deadline := time.NewTimer(time.Until(time.UnixMilli(offer.ChallengeExpiresAtMS)))
		defer deadline.Stop()
		select {
		case <-deadline.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		// Expire the offer, independently of the connection credentials used
		// for testing the old vote and the subsequent fresh proposal.
		retainedPeer = openMailbox(retainedActor, retained.device, retainedProof, false)
		siblingPeer = openMailbox(siblingActor, sibling, originalProof, false)
		oldVote, other := siblingPeer, retainedPeer
		if expireVote == "retained" {
			oldVote, other = retainedPeer, siblingPeer
		}
		obsolete := offer.Digest
		send(other, map[string]any{"op": confirmOp, "digest": obsolete}, http.StatusForbidden, nil)
		var restarted relaySiblingCollectionReply
		send(retainedPeer, invitation, http.StatusOK, &restarted)
		if restarted.State != "pending" {
			t.Fatal("expired single vote did not produce a new invitation")
		}
		var renewed struct{ Items []relaySiblingInvitation }
		send(siblingPeer, map[string]any{"op": listOp}, http.StatusOK, &renewed)
		if len(renewed.Items) != 1 || renewed.Items[0].AttemptID != listed.Items[0].AttemptID ||
			renewed.Items[0].Ticket == listed.Items[0].Ticket {
			t.Fatal("renewal must keep the addressed attempt and replace its ticket")
		}
		send(siblingPeer, map[string]any{"op": acceptOp, "attemptId": listed.Items[0].AttemptID,
			"ticket": listed.Items[0].Ticket}, http.StatusForbidden, nil)
		send(siblingPeer, map[string]any{"op": acceptOp, "attemptId": renewed.Items[0].AttemptID,
			"ticket": renewed.Items[0].Ticket}, http.StatusOK, &offer)
		if offer.State != "ready" || offer.Digest == obsolete {
			t.Fatal("renewal reused the expired approval")
		}
		send(oldVote, map[string]any{"op": confirmOp, "digest": obsolete}, http.StatusForbidden, nil)
		confirm(other, confirmOp, offer.Digest, false)
		confirm(oldVote, confirmOp, offer.Digest, true)
	} else {
		confirm(siblingPeer, confirmOp, offer.Digest, false)
	}
	invalidate := map[string]any{"op": "invalidateDirectConsent", "digest": anchor.Digest, "requestId": strings.Repeat("8", 64)}
	if revokeBeforeCommit {
		send(originalPeer, invalidate, http.StatusOK, nil)
		send(retainedPeer, map[string]any{"op": "confirmDirectConsent", "digest": offer.Digest}, http.StatusForbidden, nil)
		discover["knownRevision"], discover["knownHead"] = 0, ""
		send(siblingPeer, discover, http.StatusForbidden, nil)
		return
	}
	if expireVote == "" {
		confirm(retainedPeer, confirmOp, offer.Digest, true)
	}
	var status relayDirectConsentHTTPStatus
	send(siblingPeer, map[string]any{"op": "lookupDirectConsent", "digest": offer.Digest}, http.StatusOK, &status)
	if !status.Active {
		t.Fatal("independently enrolled confirmed sibling route is unavailable")
	}
	readReceipt := map[string]any{"op": "getConsentReceipt", "digest": offer.Digest}
	var previouslyUnspent relaySignalPreKeyProof
	checkReactivation := map[string]any{"op": "getTemporarySiblingReactivationEligibility", "digest": offer.Digest}
	assertReactivationEligible := func(peer *relayAttachmentHTTPTestPeer) {
		t.Helper()
		var result map[string]bool
		send(peer, checkReactivation, http.StatusOK, &result)
		if len(result) != 1 || !result["eligible"] {
			t.Fatalf("unexpected eligibility reply: %#v", result)
		}
	}
	send(retainedPeer, checkReactivation, http.StatusForbidden, nil)
	if exerciseReceipt {
		publisher := openMailboxWithScopes(siblingActor, sibling, originalProof, false, relayRequestReceive|relayDirectSend)
		attempt, err := temporarySiblingPreKeyAttempt(scope, retainedActor.Device, siblingActor.Device, offer.Digest)
		if err != nil {
			t.Fatal(err)
		}
		claim := map[string]any{"op": "claimConsentPreKey", "digest": offer.Digest, "attemptId": attempt}
		checkNullClaim := func(wantExpired bool) {
			t.Helper()
			var reply map[string]any
			headers := send(retainedPeer, claim, http.StatusOK, &reply)
			values := headers.Values("PawTalk-Consent-PreKey-Expired")
			if proof, ok := reply["proof"]; len(reply) != 1 || !ok || proof != nil {
				t.Fatalf("expected legacy null proof: %#v", reply)
			}
			if (!wantExpired && len(values) != 0) || (wantExpired && (len(values) != 1 || values[0] != "1")) {
				t.Fatalf("wrong claim expiry signal: %v", values)
			}
		}
		checkNullClaim(false)
		send(retainedPeer, readReceipt, http.StatusForbidden, nil)
		first := publishSignedConsentPreKey(t, ctx, publisher, sibling, scope, siblingActor.Device, siblingActor.RosterHead,
			gate.clock().Add(10*time.Second), 7)
		// Keep the never-spent candidate alive through the later route-expiry wait.
		// The 45-second fixture raced the full suite's wall-clock duration.
		fresh := publishSignedConsentPreKey(t, ctx, publisher, sibling, scope, siblingActor.Device, siblingActor.RosterHead,
			gate.clock().Add(90*time.Second), 8)
		previouslyUnspent = fresh
		var claimed relayConsentPreKeyReply
		headers := send(retainedPeer, claim, http.StatusOK, &claimed)
		if claimed.Proof == nil || *claimed.Proof != first || len(headers.Values("PawTalk-Consent-PreKey-Expired")) != 0 {
			t.Fatal("initial claim did not return the exact signed prekey without expiry signal")
		}
		send(retainedPeer, checkReactivation, http.StatusForbidden, nil)
		var receipt struct{ Ciphertext []byte }
		send(retainedPeer, readReceipt, http.StatusOK, &receipt)
		if receipt.Ciphertext != nil {
			t.Fatal("a prekey claim did not justify returning receipt ciphertext")
		}
		originalReceipt := []byte{2, 4, 6, 8}
		publish := map[string]any{"op": "publishConsentReceipt", "digest": offer.Digest,
			"ciphertext": base64.StdEncoding.EncodeToString(originalReceipt)}
		send(originalPeer, readReceipt, http.StatusForbidden, nil)
		send(siblingPeer, readReceipt, http.StatusForbidden, nil)
		send(retainedPeer, publish, http.StatusForbidden, nil)
		send(siblingPeer, publish, http.StatusOK, nil)
		sentAtExpiry := status.ExpiresAtMS
		timer := time.NewTimer(time.Until(time.UnixMilli(first.ExpiresAtMS)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		// Check the expired allocation with fresh mailbox credentials, including
		// the former peer whose otherwise-expired bearer would also yield 403.
		retainedPeer = openMailbox(retainedActor, retained.device, retainedProof, false)
		siblingPeer = openMailbox(siblingActor, sibling, originalProof, false)
		originalPeer = openMailbox(originalActor, original.device, originalProof, false)
		checkNullClaim(true)
		checkNullClaim(true)
		assertReactivationEligible(retainedPeer)
		assertReactivationEligible(siblingPeer)
		send(originalPeer, checkReactivation, http.StatusForbidden, nil)
		send(retainedPeer, readReceipt, http.StatusOK, &receipt)
		if !bytes.Equal(receipt.Ciphertext, originalReceipt) {
			t.Fatal("an expired prekey suppressed or changed the original receipt")
		}
		send(siblingPeer, publish, http.StatusOK, nil)
		publish["ciphertext"] = base64.StdEncoding.EncodeToString([]byte{2, 7})
		send(siblingPeer, publish, http.StatusForbidden, nil)
		var savedExpiry int64
		var savedReceipt []byte
		if err := store.db.QueryRowContext(ctx, `SELECT ciphertext,expires_at_ms FROM main.relay_consent_signal_receipts
			WHERE relay_id=? AND generation_id=? AND consent_digest=?`, scope.RelayID, scope.GenerationID, offer.Digest).
			Scan(&savedReceipt, &savedExpiry); err != nil || savedExpiry != sentAtExpiry || !bytes.Equal(savedReceipt, originalReceipt) {
			t.Fatalf("receipt replay changed persisted bytes or deadline: deadline=%d, %v", savedExpiry, err)
		}
		claim["attemptId"] = strings.Repeat("e", 64)
		if headers := send(retainedPeer, claim, http.StatusForbidden, nil); len(headers.Values("PawTalk-Consent-PreKey-Expired")) != 0 {
			t.Fatal("another attempt learned the allocation expired")
		}
		var spentID uint32
		if err := store.db.QueryRowContext(ctx, `SELECT ec_prekey_id FROM main.relay_consent_signal_prekey_claims
			WHERE relay_id=? AND generation_id=? AND consent_digest=?`,
			scope.RelayID, scope.GenerationID, offer.Digest).Scan(&spentID); err != nil || spentID != first.ECPreKeyID ||
			spentID == fresh.ECPreKeyID {
			t.Fatalf("expired retry replaced the spent key: %d, %v", spentID, err)
		}
		siblingPeer = openMailbox(siblingActor, sibling, originalProof, false)
	}
	if expireVote != "" || exerciseReceipt {
		// The former peer has been idle across the expiry wait. Refresh its
		// mailbox session so revocation tests the consent, not the bearer TTL.
		originalPeer = openMailbox(originalActor, original.device, originalProof, false)
	}
	send(originalPeer, invalidate, http.StatusOK, nil)
	send(siblingPeer, map[string]any{"op": "lookupDirectConsent", "digest": offer.Digest}, http.StatusOK, &status)
	if !status.Active {
		t.Fatal("an established independently enrolled route depends on the former anchor")
	}
	if exerciseReceipt {
		send(retainedPeer, readReceipt, http.StatusOK, nil)
		timer := time.NewTimer(time.Until(time.UnixMilli(status.ExpiresAtMS)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		retainedPeer = openMailbox(retainedActor, retained.device, retainedProof, false)
		siblingPeer = openMailbox(siblingActor, sibling, originalProof, false)
		send(retainedPeer, readReceipt, http.StatusForbidden, nil)
		assertReactivationEligible(retainedPeer)
		assertReactivationEligible(siblingPeer)
		var expired relayDirectConsentHTTPStatus
		send(retainedPeer, map[string]any{"op": "lookupDirectConsent", "digest": offer.Digest}, http.StatusOK, &expired)
		if expired.Active {
			t.Fatal("eligibility reopened the expired delivery route")
		}
		issue := map[string]any{"op": "issueTemporarySiblingReactivation", "digest": offer.Digest}
		var offered, received relayDirectConsentRefreshIssueReply
		delayPrepare.Store(true)
		send(retainedPeer, issue, http.StatusOK, &offered)
		delayPrepare.Store(false)
		send(siblingPeer, issue, http.StatusOK, &received)
		if offered.Digest == offer.Digest || offered.Digest != received.Digest ||
			offered.PeerDeviceID != siblingActor.Device.DeviceID || received.PeerDeviceID != retainedActor.Device.DeviceID ||
			offered.ChallengeExpiresAtMS != received.ChallengeExpiresAtMS || offered.RouteExpiresAtMS <= status.ExpiresAtMS ||
			offered.PeerRosterHead != siblingActor.RosterHead || received.PeerRosterHead != retainedActor.RosterHead {
			t.Fatalf("devices did not receive the same bounded successor: %+v %+v", offered, received)
		}
		vote := func(device relayDirectRoutePairDevice, key ed25519.PrivateKey) map[string]any {
			t.Helper()
			frame, err := temporarySiblingReactivationVoteFrame(offer.Digest, offered.Digest, scope, device)
			if err != nil {
				t.Fatal(err)
			}
			return map[string]any{"op": "confirmTemporarySiblingReactivation", "anchorDigest": offer.Digest,
				"digest": offered.Digest, "signature": signature(key, frame)}
		}
		receiverVote := vote(siblingActor.Device, sibling)
		senderVote := vote(retainedActor.Device, retained.device)
		send(retainedPeer, receiverVote, http.StatusForbidden, nil)
		send(retainedPeer, map[string]any{"op": "confirmDirectConsent", "digest": offered.Digest}, http.StatusForbidden, nil)
		var settled map[string]bool
		send(siblingPeer, receiverVote, http.StatusOK, &settled)
		if settled["committed"] {
			t.Fatal("one vote activated the successor")
		}
		send(siblingPeer, receiverVote, http.StatusOK, &settled)
		if settled["committed"] {
			t.Fatal("replay counted as a second independent vote")
		}
		send(retainedPeer, senderVote, http.StatusOK, &settled)
		if !settled["committed"] {
			t.Fatal("second authorized device could not activate the successor")
		}
		send(retainedPeer, senderVote, http.StatusOK, &settled)
		if !settled["committed"] {
			t.Fatal("committed vote could not be recovered after losing the reply")
		}
		var active relayDirectConsentHTTPStatus
		send(retainedPeer, map[string]any{"op": "lookupDirectConsent", "digest": offered.Digest}, http.StatusOK, &active)
		if !active.Active || active.SendRevision != status.ReceiveRevision+1 || active.ReceiveRevision != status.SendRevision+1 {
			t.Fatalf("successor did not replace both directions: %+v, previous %+v", active, status)
		}
		packet := map[string]any{"op": "submit", "recipientId": siblingActor.Device.ProfileID, "recipientDeviceId": siblingActor.Device.DeviceID,
			"envelopeId": strings.Repeat("d", 64), "expiresAtMs": gate.clock().Add(time.Minute).UnixMilli(),
			"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque successor fixture packet"))}
		send(retainedPeer, packet, http.StatusForbidden, nil)
		packet["routeRevision"] = status.ReceiveRevision
		send(retainedPeer, packet, http.StatusForbidden, nil)
		packet["routeRevision"] = active.SendRevision
		send(retainedPeer, packet, http.StatusOK, nil)
		send(retainedPeer, readReceipt, http.StatusForbidden, nil)
		attempt, err := temporarySiblingPreKeyAttempt(scope, retainedActor.Device, siblingActor.Device, offer.Digest)
		if err != nil {
			t.Fatal(err)
		}
		send(retainedPeer, map[string]any{"op": "claimConsentPreKey", "digest": offer.Digest, "attemptId": attempt}, http.StatusForbidden, nil)
		send(retainedPeer, checkReactivation, http.StatusForbidden, nil)
		nextAttempt, err := temporarySiblingPreKeyAttempt(scope, retainedActor.Device, siblingActor.Device, offered.Digest)
		if err != nil || nextAttempt == attempt {
			t.Fatalf("bootstrap reused its predecessor's allocation: %v", err)
		}
		publisher := openMailboxWithScopes(siblingActor, sibling, originalProof, false, relayRequestReceive|relayDirectSend)
		next := publishSignedConsentPreKey(t, ctx, publisher, sibling, scope, siblingActor.Device, siblingActor.RosterHead,
			gate.clock().Add(time.Minute), 9)
		nextClaim := map[string]any{"op": "claimConsentPreKey", "digest": offered.Digest, "attemptId": attempt}
		send(retainedPeer, nextClaim, http.StatusForbidden, nil)
		nextClaim["attemptId"] = nextAttempt
		var allocated relaySignalPreKeyProof
		for range 2 {
			var obtained relayConsentPreKeyReply
			send(retainedPeer, nextClaim, http.StatusOK, &obtained)
			if obtained.Proof == nil || (*obtained.Proof != next && *obtained.Proof != previouslyUnspent) {
				if obtained.Proof == nil {
					t.Fatal("successor returned no signed key")
				}
				t.Fatalf("successor allocated unexpected signed key: got EC/PQ %d/%d expiry %d; next %d/%d expiry %d; previous unspent %d/%d expiry %d",
					obtained.Proof.ECPreKeyID, obtained.Proof.PQPreKeyID, obtained.Proof.ExpiresAtMS,
					next.ECPreKeyID, next.PQPreKeyID, next.ExpiresAtMS,
					previouslyUnspent.ECPreKeyID, previouslyUnspent.PQPreKeyID, previouslyUnspent.ExpiresAtMS)
			}
			if allocated.ECPreKeyID != 0 && allocated != *obtained.Proof {
				t.Fatal("successor changed its allocation on an exact retry")
			}
			allocated = *obtained.Proof
		}
		send(siblingPeer, map[string]any{"op": "invalidateDirectConsent", "digest": offered.Digest,
			"requestId": strings.Repeat("9", 64)}, http.StatusOK, nil)
		send(retainedPeer, senderVote, http.StatusForbidden, nil)
		send(siblingPeer, receiverVote, http.StatusForbidden, nil)
		return
	}
	if _, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM main.relay_temporary_device_enrollment
			WHERE relay_id=? AND generation_id=? AND profile_id=? AND device_id=?`,
			scope.RelayID, scope.GenerationID, siblingActor.Device.ProfileID, siblingActor.Device.DeviceID)
		return relaySiblingCollectionWrite(result, err)
	}); err != nil {
		t.Fatal(err)
	}
	send(siblingPeer, map[string]any{"op": "lookupDirectConsent", "digest": offer.Digest}, http.StatusOK, &status)
	if status.Active {
		t.Fatal("active profile grant masked missing exact sibling admission")
	}
}
