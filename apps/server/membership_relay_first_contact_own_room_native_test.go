//go:build linux || windows

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"pawtalk/server/internal/access"
)

// prepareFirstContactOwnTemporaryRoom starts a second real, volatile Relay for
// the same Friends roster as the first-contact fixture. The two Community
// devices are independently enrolled; the room grants no own-device delivery
// permission before both exact Friends devices vote through HTTPS.
func prepareFirstContactOwnTemporaryRoom(t *testing.T, ctx context.Context, writer, sibling, sender ed25519.PrivateKey,
	proof, senderProof relayRosterProof) map[string]any {
	t.Helper()
	store := testMembershipStore(t)
	certificate, fingerprint, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	community := newTestMemberSigner(74)
	siblingCommunity := newTestMemberSigner(75).device
	owner := protectedSelfhostOwner{ProfileKey: hex.EncodeToString(community.root.Public().(ed25519.PublicKey)),
		DeviceKey: hex.EncodeToString(community.device.Public().(ed25519.PublicKey)), AgreementKey: testRecipientKey(t, 11),
		Nickname: "Friends proof qualification", DeviceLabel: "First"}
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
	t.Cleanup(release)
	scope := relay.mailbox.gate.authority.scope
	handler := restrictTemporarySelfhostRelay(protectedStandaloneHTTPHandler(runtime, config{}, nil, relay))
	trace := newTemporaryOwnDeviceNativeTrace()
	handler = trace.wrap(handler)
	var peakSessions atomic.Int64
	telemetryDirectory := t.TempDir()
	stages := []string{"bootstrap", "friendship", "poll", "checklist"}
	stageSessions := make(map[string][3]int)
	var stageMu sync.Mutex
	observed := handler
	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed.ServeHTTP(w, r)
		relay.mailbox.gate.runtime.mu.Lock()
		active := int64(len(relay.mailbox.gate.runtime.active))
		now := relay.mailbox.gate.runtime.clock().UnixMilli()
		valid := 0
		for _, entry := range relay.mailbox.gate.runtime.active {
			if entry.ExpiresMS > now {
				valid++
			}
		}
		relay.mailbox.gate.runtime.mu.Unlock()
		stageMu.Lock()
		for _, stage := range stages {
			if _, seen := stageSessions[stage]; seen {
				continue
			}
			if _, err := os.Stat(filepath.Join(telemetryDirectory, stage)); err == nil {
				stageSessions[stage] = [3]int{int(active), valid, int(peakSessions.Load())}
			}
		}
		stageMu.Unlock()
		for old := peakSessions.Load(); active > old; old = peakSessions.Load() {
			if peakSessions.CompareAndSwap(old, active) {
				break
			}
		}
	})
	t.Cleanup(func() {
		stageMu.Lock()
		for _, stage := range stages {
			if sample, ok := stageSessions[stage]; ok {
				t.Logf("secondary room after %s: retained=%d live=%d priorPeak=%d limit=%d", stage,
					sample[0], sample[1], sample[2], relay.mailbox.gate.runtime.limits.MaxActive)
			}
		}
		stageMu.Unlock()
		trace.mu.Lock()
		defer trace.mu.Unlock()
		t.Logf("secondary temporary room HTTPS accepted=%v rejected=%v votes=%v", trace.accepted, trace.rejected, trace.votes)
		if peakSessions.Load() > 0 {
			t.Logf("secondary temporary room peak active sessions=%d/%d", peakSessions.Load(), relay.mailbox.gate.runtime.limits.MaxActive)
		}
	})
	server := httptest.NewUnstartedServer(handler)
	address, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		server.Listener.Close()
		t.Fatal("secondary room must listen only on loopback")
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := selfhostPinnedClient(certificate.Leaf, fingerprint)
	t.Cleanup(client.CloseIdleConnections)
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
	deviceID := func(key ed25519.PrivateKey) string { return publicKeyID(key.Public().(ed25519.PublicKey)) }
	signature := func(key ed25519.PrivateKey, frame []byte) string { return b64.EncodeToString(ed25519.Sign(key, frame)) }
	// The sender joins as a separate Community profile and enrolls its own
	// Friends device. Sharing the owner's admission would skip Host authority.
	senderCommunity := newTestMemberSigner(76)
	inviteKey := newTestMemberSigner(77).device
	invite := access.InviteCreate{ID: strings.Repeat("6", 32), TokenHash: deviceID(inviteKey), PolicyDigest: ready.AnchorDigest}
	inviteFrame, err := protectedInvitationFrame(ready.ServerID, access.Principal{ProfileID: primarySession.ProfileID,
		DeviceID: primarySession.DeviceID}, invite, 1)
	if err != nil {
		t.Fatal(err)
	}
	invite.Signature = ed25519.Sign(community.device, inviteFrame)
	request(http.MethodPost, "/api/v3/invites", primarySession.Token, invite, http.StatusOK, nil)
	redeem := access.InviteRedeem{InviteID: invite.ID, OperationID: strings.Repeat("7", 32), Nickname: "Sender",
		InvitePublicKey:  b64.EncodeToString(inviteKey.Public().(ed25519.PublicKey)),
		ProfilePublicKey: b64.EncodeToString(senderCommunity.root.Public().(ed25519.PublicKey)),
		DevicePublicKey:  b64.EncodeToString(senderCommunity.device.Public().(ed25519.PublicKey)), AgreementKey: testRecipientKey(t, 32)}
	redeemFrame, err := protectedInviteRedemptionFrame(ready.ServerID, ready.CutoverDigest, redeem)
	if err != nil {
		t.Fatal(err)
	}
	redeem.ProfileSignature, redeem.DeviceSignature, redeem.InviteSignature = signature(senderCommunity.root, redeemFrame),
		signature(senderCommunity.device, redeemFrame), signature(inviteKey, redeemFrame)
	request(http.MethodPost, "/api/v3/invites/redeem", "", redeem, http.StatusOK, nil)
	senderSession := openCommunity(senderCommunity.device)
	siblingCommunityID := bindTemporaryOwnDeviceHTTPSFixture(t, request, primarySession, community.device, siblingCommunity)
	siblingSession := openCommunity(siblingCommunity)
	if senderSession.ProfileID == primarySession.ProfileID {
		t.Fatal("sender must have an independent Community identity")
	}
	if primarySession.ProfileID != siblingSession.ProfileID || siblingSession.DeviceID != siblingCommunityID {
		t.Fatal("secondary room did not enroll two independent Community devices")
	}
	roster := verifiedTestRelayRoster(t, proof)
	enroll := func(session protectedSessionReceipt, communityKey, friendsKey ed25519.PrivateKey,
		proof relayRosterProof, roster verifiedRelayRoster) relayProtectedEnrollmentGrant {
		t.Helper()
		var prepared struct{ Intent relayEnrollmentIntent }
		request(http.MethodPost, relayEnrollmentPreparePath, session.Token, map[string]string{"relayAudience": scope.RelayID,
			"relayGeneration": scope.GenerationID, "friendsProfileId": roster.profileID,
			"friendsDeviceId": publicKeyID(friendsKey.Public().(ed25519.PublicKey)), "friendsRosterHead": roster.head}, http.StatusOK, &prepared)
		frame, err := prepared.Intent.frame()
		if err != nil || prepared.Intent.CommunityDeviceID != session.DeviceID {
			t.Fatalf("invalid protected enrollment: %v", err)
		}
		var result relayProtectedEnrollmentGrant
		request(http.MethodPost, relayEnrollmentCommitPath, session.Token, map[string]any{"intent": prepared.Intent, "roster": proof,
			"communitySignature": b64.EncodeToString(ed25519.Sign(communityKey, frame)),
			"friendsSignature":   b64.EncodeToString(ed25519.Sign(friendsKey, frame))}, http.StatusOK, &result)
		return result
	}
	grant := enroll(primarySession, community.device, writer, proof, roster)
	senderRoster := verifiedTestRelayRoster(t, senderProof)
	senderGrant := enroll(senderSession, senderCommunity.device, sender, senderProof, senderRoster)
	if senderGrant.GrantID == grant.GrantID {
		t.Fatal("sender reused recipient grant")
	}
	config := client.Transport.(*http.Transport).TLSClientConfig.Clone()
	config.ServerName, config.NextProtos = "127.0.0.1", []string{"http/1.1"}
	dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: config}
	connection, err := dialer.DialContext(ctx, "tcp4", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	secure := connection.(*tls.Conn)
	t.Cleanup(func() { _ = secure.Close() })
	if deadline, ok := ctx.Deadline(); ok {
		if err := secure.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	publisher := &relayAttachmentHTTPTestPeer{connection: secure, reader: bufio.NewReader(secure), endpoint: server.URL + relayMailboxHTTPPath}
	binding, err := relayConnectionBinding(publisher.connection)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := relayRosterPublicationFrame(scope, grant.GrantID, roster.head, binding)
	if err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, publisher.post(t, ctx, map[string]any{"op": "publishRoster", "grantId": grant.GrantID,
		"roster": proof, "signature": b64.EncodeToString(ed25519.Sign(writer, frame))}), http.StatusOK, nil)
	senderFrame, err := relayRosterPublicationFrame(scope, senderGrant.GrantID, senderRoster.head, binding)
	if err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, publisher.post(t, ctx, map[string]any{"op": "publishRoster", "grantId": senderGrant.GrantID,
		"roster": senderProof, "signature": b64.EncodeToString(ed25519.Sign(sender, senderFrame))}), http.StatusOK, nil)
	independent := enroll(siblingSession, siblingCommunity, sibling, proof, roster)
	if independent.GrantID != grant.GrantID || independent.ExpiresAtMS != grant.ExpiresAtMS || !independent.Reused {
		t.Fatal("secondary room did not retain one exact Friends grant across both Community device enrollments")
	}
	if !strings.HasPrefix(server.URL, "https://127.0.0.1:") {
		t.Fatal("secondary room escaped loopback")
	}
	return map[string]any{
		"dialOrigin": server.URL, "origin": "https://10.12.13.14:" + strings.TrimPrefix(server.URL, "https://127.0.0.1:"),
		"certPem":        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"tlsFingerprint": fingerprint, "serverId": ready.ServerID, "cutoverDigest": ready.CutoverDigest, "anchorDigest": ready.AnchorDigest,
		"relayId": scope.RelayID, "generationId": scope.GenerationID, "roster": proof, "profileId": roster.profileID,
		"rosterHead": roster.head, "grantId": grant.GrantID, "expiresAtMs": grant.ExpiresAtMS,
		"writerCommunityDeviceId": primarySession.DeviceID, "replicaCommunityDeviceId": siblingSession.DeviceID,
		"communityProfileId": primarySession.ProfileID, "senderCommunityProfileId": senderSession.ProfileID,
		"senderGrantId": senderGrant.GrantID, "senderRosterHead": senderRoster.head,
		"telemetryDirectory": telemetryDirectory,
	}
}
