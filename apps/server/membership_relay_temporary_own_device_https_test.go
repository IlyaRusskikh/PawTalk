//go:build linux || windows

package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func bindTemporaryOwnDeviceHTTPSFixture(t *testing.T, request func(string, string, string, any, int, any),
	session protectedSessionReceipt, approver, applicant ed25519.PrivateKey) string {
	t.Helper()
	var challenge protectedDeviceBindingChallenge
	request(http.MethodPost, "/api/v3/devices/bind/challenge", session.Token, struct{}{}, http.StatusOK, &challenge)
	agreement, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := hex.DecodeString(challenge.ServerAgreementKey)
	if err != nil {
		t.Fatal(err)
	}
	serverAgreement, err := ecdh.X25519().NewPublicKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := agreement.ECDH(serverAgreement)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(shared)
	proposal := protectedDeviceBindingProposal{PolicyHead: challenge.PolicyHead, OperationID: challenge.OperationID, Nonce: challenge.Nonce,
		ExpiresAt: challenge.ExpiresAt, ServerAgreementKey: challenge.ServerAgreementKey,
		SigningKey: hex.EncodeToString(applicant.Public().(ed25519.PublicKey)), AgreementKey: publicMigrationAgreementKey(agreement)}
	frame, err := signatureFrame("pawtalk-protected-device-bind-v1", challenge.ServerID, challenge.CutoverDigest,
		challenge.ProfileID, challenge.ApproverDeviceID, challenge.PolicyHead, challenge.OperationID, challenge.Nonce,
		strconv.FormatInt(challenge.ExpiresAt, 10), challenge.ServerAgreementKey, proposal.SigningKey, proposal.AgreementKey)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, shared)
	mac.Write(frame)
	proposal.AgreementProof = b64.EncodeToString(mac.Sum(nil))
	proposal.ApplicantProof = b64.EncodeToString(ed25519.Sign(applicant, frame))
	approval, err := signatureFrame("pawtalk-protected-device-bind-approval-v1", publicKeyID(frame), proposal.ApplicantProof, proposal.AgreementProof)
	if err != nil {
		t.Fatal(err)
	}
	proposal.ApproverProof = b64.EncodeToString(ed25519.Sign(approver, approval))
	var result struct{ ProfileID, DeviceID string }
	request(http.MethodPost, "/api/v3/devices/bind/apply", session.Token, proposal, http.StatusOK, &result)
	if result.ProfileID != session.ProfileID || result.DeviceID != publicKeyID(applicant.Public().(ed25519.PublicKey)) || result.DeviceID == session.DeviceID {
		t.Fatal("protected binding did not join the distinct applicant to the exact original Community profile")
	}
	return result.DeviceID
}

func TestTemporaryOwnDeviceConsentThroughIndependentProtectedDevicesHTTPS(t *testing.T) {
	testTemporaryOwnDeviceConsentHTTPS(t, "")
}

func TestTemporaryOwnDeviceSyncNativeElectronHTTPS(t *testing.T) {
	testTemporaryOwnDeviceConsentHTTPS(t, nativeRelayElectron(t))
}

func TestTemporaryOwnDeviceInteractiveBatchesNativeElectronHTTPS(t *testing.T) {
	t.Setenv("PAWTALK_QUALIFY_OWN_INTERACTIVE_BATCHES", "1")
	testTemporaryOwnDeviceConsentHTTPS(t, nativeRelayElectron(t))
}

func TestTemporaryOwnDeviceLifecycleClosureNativeElectronHTTPS(t *testing.T) {
	electron := nativeRelayElectron(t)
	t.Setenv("PAWTALK_QUALIFY_EAR08_OWN_CLOSURE", "1")
	testTemporaryOwnDeviceConsentHTTPS(t, electron)
}

func testTemporaryOwnDeviceConsentHTTPS(t *testing.T, electron string) {
	t.Helper()
	timeout := 30 * time.Second
	if electron != "" {
		timeout = 100 * time.Second
	}
	if os.Getenv("PAWTALK_QUALIFY_EAR08_OWN_CLOSURE") == "1" ||
		os.Getenv("PAWTALK_QUALIFY_OWN_INTERACTIVE_COMPLETION") == "1" ||
		os.Getenv("PAWTALK_QUALIFY_OWN_INTERACTIVE_AUTHOR") == "1" {
		timeout = 170 * time.Second
	}
	if os.Getenv("PAWTALK_QUALIFY_OWN_INTERACTIVE_BATCHES") == "1" {
		timeout = 8 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	store := testMembershipStore(t)
	certificate, fingerprint, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	community := newTestMemberSigner(74)
	siblingCommunity := newTestMemberSigner(75).device
	owner := protectedSelfhostOwner{ProfileKey: hex.EncodeToString(community.root.Public().(ed25519.PublicKey)),
		DeviceKey: hex.EncodeToString(community.device.Public().(ed25519.PublicKey)), AgreementKey: testRecipientKey(t, 11),
		Nickname: "Temporary sync fixture", DeviceLabel: "First"}
	pending, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	runtime, ready, err := pending.activate(ctx, store, signProtectedSelfhostFixture(t, pending.offer, fingerprint, owner.AgreementKey, community))
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, secret := temporaryRelayFixtureBootstrap(t)
	relay, release, err := prepareTemporarySelfhostRelay(ctx, ctx, runtime, ready, bootstrap, temporaryRelayFixtureParent(t, bootstrap, secret))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	scope := relay.mailbox.gate.authority.scope
	handler := restrictTemporarySelfhostRelay(protectedStandaloneHTTPHandler(runtime, config{}, nil, relay))
	trace := newTemporaryOwnDeviceNativeTrace()
	if electron != "" {
		handler = trace.wrap(handler)
	}
	server := httptest.NewUnstartedServer(handler)
	address, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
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
	openCommunity := func(key ed25519.PrivateKey) protectedSessionReceipt {
		t.Helper()
		var challenge protectedSessionChallenge
		request(http.MethodGet, "/api/v3/session/challenge", "", nil, http.StatusOK, &challenge)
		device := publicKeyID(key.Public().(ed25519.PublicKey))
		frame, err := signatureFrame("pawtalk-protected-session-v1", ready.ServerID, ready.CutoverDigest, ready.Binding, challenge.Nonce, device)
		if err != nil {
			t.Fatal(err)
		}
		var session protectedSessionReceipt
		request(http.MethodPost, "/api/v3/session/open", "", protectedSessionRequest{DeviceID: device, Nonce: challenge.Nonce,
			Signature: b64.EncodeToString(ed25519.Sign(key, frame))}, http.StatusCreated, &session)
		return session
	}
	primarySession := openCommunity(community.device)
	siblingCommunityID := bindTemporaryOwnDeviceHTTPSFixture(t, request, primarySession, community.device, siblingCommunity)
	siblingSession := openCommunity(siblingCommunity)
	if primarySession.ProfileID != siblingSession.ProfileID || siblingSession.DeviceID != siblingCommunityID {
		t.Fatal("fixture did not open independent devices of one current Community profile")
	}
	friends := newTestMemberSigner(76)
	sibling := newTestMemberSigner(77).device
	primaryID, siblingID := publicKeyID(friends.device.Public().(ed25519.PublicKey)), publicKeyID(sibling.Public().(ed25519.PublicKey))
	proof := signTestRelayRoster(t, friends.root, friends.device, verifiedRelayRoster{}, time.Now(), sibling)
	roster := verifiedTestRelayRoster(t, proof)
	enroll := func(session protectedSessionReceipt, communityKey, friendsKey ed25519.PrivateKey) relayProtectedEnrollmentGrant {
		t.Helper()
		var prepared struct{ Intent relayEnrollmentIntent }
		request(http.MethodPost, relayEnrollmentPreparePath, session.Token, map[string]string{"relayAudience": scope.RelayID,
			"relayGeneration": scope.GenerationID, "friendsProfileId": roster.profileID,
			"friendsDeviceId": publicKeyID(friendsKey.Public().(ed25519.PublicKey)), "friendsRosterHead": roster.head}, http.StatusOK, &prepared)
		frame, err := prepared.Intent.frame()
		if err != nil || prepared.Intent.CommunityDeviceID != session.DeviceID {
			t.Fatalf("enrollment changed the protected device: %v", err)
		}
		var result relayProtectedEnrollmentGrant
		request(http.MethodPost, relayEnrollmentCommitPath, session.Token, map[string]any{"intent": prepared.Intent, "roster": proof,
			"communitySignature": b64.EncodeToString(ed25519.Sign(communityKey, frame)),
			"friendsSignature":   b64.EncodeToString(ed25519.Sign(friendsKey, frame))}, http.StatusOK, &result)
		return result
	}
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
	grant := enroll(primarySession, community.device, friends.device)
	publisher := dial()
	binding, err := relayConnectionBinding(publisher.connection)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := relayRosterPublicationFrame(scope, grant.GrantID, roster.head, binding)
	if err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, publisher.post(t, ctx, map[string]any{"op": "publishRoster", "grantId": grant.GrantID,
		"roster": proof, "signature": b64.EncodeToString(ed25519.Sign(friends.device, frame))}), http.StatusOK, nil)
	if electron != "" {
		independent := enroll(siblingSession, siblingCommunity, sibling)
		if independent.GrantID != grant.GrantID || independent.ExpiresAtMS != grant.ExpiresAtMS || !independent.Reused {
			t.Fatal("independent Community device did not receive the exact common profile grant")
		}
		_ = publisher.connection.Close()
		runTemporaryOwnDeviceNativeHTTPS(t, ctx, electron, server.URL, certificate, fingerprint, ready,
			relay, scope, proof, roster, grant, friends.root, friends.device, sibling, primarySession, siblingSession, trace)
		return
	}
	if sameDevice := enroll(openCommunity(community.device), community.device, sibling); sameDevice.GrantID != grant.GrantID || !sameDevice.Reused {
		t.Fatal("fixture did not record two Paw device witnesses for the same Community device")
	}
	begin := func(peer *relayAttachmentHTTPTestPeer, key ed25519.PrivateKey, scopes relayRequestScope, want int) relaySessionChallenge {
		t.Helper()
		claim := relaySessionClaim{ProfileID: roster.profileID, DeviceID: publicKeyID(key.Public().(ed25519.PublicKey)), RosterHead: roster.head, Scopes: scopes}
		var reply struct{ Challenge relayDeviceChallenge }
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": "begin", "profileId": claim.ProfileID,
			"deviceId": claim.DeviceID, "rosterHead": claim.RosterHead, "scopes": scopes}), want, &reply)
		if want != http.StatusOK {
			if reply.Challenge.Nonce != "" {
				t.Fatal("denied session unexpectedly received a challenge")
			}
			return relaySessionChallenge{}
		}
		challenge := reply.Challenge
		if challenge.RelayID != scope.RelayID || challenge.GenerationID != scope.GenerationID || challenge.DeviceID != claim.DeviceID || challenge.Scopes != scopes {
			t.Fatal("challenge did not bind exact generation, device and scope")
		}
		actual, err := relayConnectionBinding(peer.connection)
		if err != nil {
			t.Fatal(err)
		}
		return relaySessionChallenge{Scope: scope, Claim: claim, RuntimeID: challenge.RuntimeID, Nonce: challenge.Nonce,
			IssuedMS: challenge.IssuedMS, ExpiresMS: challenge.ExpiresMS, binding: actual}
	}
	finish := func(peer *relayAttachmentHTTPTestPeer, key ed25519.PrivateKey, challenge relaySessionChallenge, want int) http.Header {
		t.Helper()
		var reply struct{ Credential string }
		headers := readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": "finish", "nonce": challenge.Nonce,
			"signature": signRelaySessionTestChallenge(t, challenge, key)}), want, &reply)
		peer.credential = reply.Credential
		if (reply.Credential != "") != (want == http.StatusOK) {
			t.Fatal("credential did not reflect the exact signed decision")
		}
		return headers
	}
	primary, replica := dial(), dial()
	for i, actor := range []struct {
		peer *relayAttachmentHTTPTestPeer
		key  ed25519.PrivateKey
	}{{primary, friends.device}, {replica, sibling}} {
		headers := finish(actor.peer, actor.key, begin(actor.peer, actor.key, relayDirectConsentSessionScopes, http.StatusOK), http.StatusOK)
		if headers.Get("PawTalk-Temporary-Own-Device-Consent") != "1" || headers.Get(relayMailboxStorageHeader) != "volatile" {
			t.Fatalf("temporary own-device control unavailable to authenticated device %d", i)
		}
	}
	prepare := map[string]any{"op": "prepareTemporaryOwnDeviceConsent", "peerDeviceId": siblingID}
	readRelayAttachmentHTTPTestResponse(t, primary.post(t, ctx, prepare), http.StatusForbidden, nil)
	if independent := enroll(siblingSession, siblingCommunity, sibling); independent.GrantID != grant.GrantID || !independent.Reused {
		t.Fatal("independent Community device enrollment did not bind the same active profile grant")
	}
	var offer temporaryOwnDeviceConsentOffer
	readRelayAttachmentHTTPTestResponse(t, primary.post(t, ctx, prepare), http.StatusOK, &offer)
	if offer.ProfileID != roster.profileID || offer.RosterHead != roster.head || offer.GenerationID != scope.GenerationID || offer.Digest == "" {
		t.Fatal("two-device consent was offered outside the exact granted scope")
	}
	vote := func(peer *relayAttachmentHTTPTestPeer, key ed25519.PrivateKey, actorID, peerID, want string) {
		t.Helper()
		frame, err := temporaryOwnDeviceConsentFrame(offer.Digest, actorID)
		if err != nil {
			t.Fatal(err)
		}
		var reply relayTemporaryOwnDeviceConsentReply
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": "confirmTemporaryOwnDeviceConsent", "peerDeviceId": peerID,
			"digest": offer.Digest, "signature": b64.EncodeToString(ed25519.Sign(key, frame))}), http.StatusOK, &reply)
		if reply.Status != want {
			t.Fatalf("confirmation status = %q; want %q", reply.Status, want)
		}
	}
	vote(primary, friends.device, primaryID, siblingID, "waiting")
	begin(dial(), friends.device, relayOwnDeviceSend, http.StatusForbidden)
	vote(replica, sibling, siblingID, primaryID, "active")
	vote(primary, friends.device, primaryID, siblingID, "active")
	var inboxes [2]*relayAttachmentHTTPTestPeer
	for index, key := range []ed25519.PrivateKey{friends.device, sibling} {
		for _, direction := range []relayRequestScope{relayOwnDeviceSend, relayOwnDeviceReceive} {
			peer := dial()
			if headers := finish(peer, key, begin(peer, key, direction, http.StatusOK), http.StatusOK); headers.Get("PawTalk-Own-Device-Sync") != "1" {
				t.Fatal("confirmed permission did not reach the own-device session")
			}
			if direction == relayOwnDeviceReceive {
				inboxes[index] = peer
			}
		}
	}
	pendingInbox := func(want int) {
		t.Helper()
		for index, sender := range []string{siblingID, primaryID} {
			readRelayAttachmentHTTPTestResponse(t, inboxes[index].post(t, ctx, map[string]any{"op": "pendingOwnDeviceSync",
				"senderDeviceId": sender, "routeRevision": 1}), want, nil)
		}
	}
	pendingInbox(http.StatusOK)
	stalePeer := dial()
	stale := begin(stalePeer, sibling, relayOwnDeviceSend, http.StatusOK)
	stale.Scope.GenerationID = strings.Repeat("f", 64)
	finish(stalePeer, sibling, stale, http.StatusForbidden)
	var revoked relayTemporaryOwnDeviceConsentReply
	readRelayAttachmentHTTPTestResponse(t, replica.post(t, ctx, map[string]any{"op": "revokeTemporaryOwnDeviceConsent", "peerDeviceId": primaryID,
		"digest": offer.Digest, "requestId": strings.Repeat("9", 64)}), http.StatusOK, &revoked)
	if revoked.Status != "revoked" {
		t.Fatal("authorized revoke did not report both directional permissions retired")
	}
	pendingInbox(http.StatusForbidden)
	for _, key := range []ed25519.PrivateKey{friends.device, sibling} {
		for _, direction := range []relayRequestScope{relayOwnDeviceSend, relayOwnDeviceReceive} {
			begin(dial(), key, direction, http.StatusForbidden)
		}
	}
}
