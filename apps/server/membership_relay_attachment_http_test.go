//go:build linux || windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayAttachmentHTTPTestPeer struct {
	connection *tls.Conn
	reader     *bufio.Reader
	endpoint   string
	credential string
	canResume  bool
}

type relayUploadBackpressureObserver struct {
	http.ResponseWriter
	slots chan struct{}
	used  *atomic.Int32
}

func (w relayUploadBackpressureObserver) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w relayUploadBackpressureObserver) WriteHeader(status int) {
	if status == http.StatusServiceUnavailable {
		w.used.Store(int32(len(w.slots)))
	}
	w.ResponseWriter.WriteHeader(status)
}

func (peer *relayAttachmentHTTPTestPeer) request(t *testing.T, ctx context.Context, method, contentType string,
	objectID string, body []byte) *http.Response {
	t.Helper()
	return peer.requestWithOffset(t, ctx, method, contentType, objectID, nil, body)
}

func (peer *relayAttachmentHTTPTestPeer) requestWithOffset(t *testing.T, ctx context.Context, method, contentType string,
	objectID string, offset *int64, body []byte) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, method, peer.endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", contentType)
	if peer.credential != "" {
		request.Header.Set("Authorization", "Bearer "+peer.credential)
	}
	if objectID != "" {
		request.Header.Set("PawTalk-Attachment-Id", objectID)
	}
	if offset != nil {
		request.Header.Set("PawTalk-Attachment-Offset", strconv.FormatInt(*offset, 10))
	}
	if err := request.Write(peer.connection); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(peer.reader, request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func (peer *relayAttachmentHTTPTestPeer) post(t *testing.T, ctx context.Context, request map[string]any) *http.Response {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return peer.request(t, ctx, http.MethodPost, "application/json", "", body)
}

func readRelayAttachmentHTTPTestResponse(t *testing.T, response *http.Response, wantStatus int, value any) http.Header {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(body) > 4096 || response.StatusCode != wantStatus {
		t.Fatalf("mailbox response status = %d, want %d, length = %d, error = %v", response.StatusCode, wantStatus, len(body), err)
	}
	if value != nil {
		if err := json.Unmarshal(body, value); err != nil {
			t.Fatal(err)
		}
	}
	return response.Header
}

func newRelayAttachmentHTTPTestServer(t *testing.T, handler http.Handler) (*httptest.Server, tls.Certificate) {
	t.Helper()
	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, certificate
}

func startRelayAttachmentHTTPTestServer(t *testing.T, handler http.Handler) func(context.Context) *relayAttachmentHTTPTestPeer {
	t.Helper()
	server, certificate := newRelayAttachmentHTTPTestServer(t, handler)
	pin := sha256.Sum256(certificate.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	return func(ctx context.Context) *relayAttachmentHTTPTestPeer {
		t.Helper()
		dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
			RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin ||
					state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "http/1.1" {
					return errors.New("unexpected attachment fixture TLS peer or negotiated protocol")
				}
				return nil
			},
		}}
		conn, err := dialer.DialContext(ctx, "tcp4", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		secure := conn.(*tls.Conn)
		t.Cleanup(func() { _ = secure.Close() })
		deadline, _ := ctx.Deadline()
		if err := secure.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return &relayAttachmentHTTPTestPeer{connection: secure, reader: bufio.NewReader(secure), endpoint: server.URL + relayMailboxHTTPPath}
	}
}

func TestRelayAttachmentHTTPNodeBinaryTransport(t *testing.T) {
	t.Run("whole-upload", func(t *testing.T) { testRelayAttachmentHTTPNodeBinaryTransport(t, false) })
	t.Run("lost-upload-ack", func(t *testing.T) { testRelayAttachmentHTTPNodeBinaryTransport(t, true) })
}

type dropAttachmentAcknowledgement struct {
	http.ResponseWriter
	dropped *atomic.Bool
	closed  bool
}

func (w *dropAttachmentAcknowledgement) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *dropAttachmentAcknowledgement) WriteHeader(status int) {
	if status == http.StatusOK && !w.dropped.Load() {
		connection, _, err := http.NewResponseController(w.ResponseWriter).Hijack()
		if err == nil {
			w.closed = true
			w.dropped.Store(true)
			_ = connection.Close()
			return
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *dropAttachmentAcknowledgement) Write(body []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	return w.ResponseWriter.Write(body)
}

func testRelayAttachmentHTTPNodeBinaryTransport(t *testing.T, resumeUpload bool) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("The Windows Client mailbox fixture requires Node.js")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	fixture.gate.runtime.discardCredential(fixture.senderToken)
	fixture.gate.runtime.discardCredential(fixture.readerToken)
	if resumeUpload {
		// The fixture clock is fixed, so closed TLS sessions do not age out.
		fixture.gate.runtime.limits.MaxActive = 8
	}
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: 2 << 20, MaxReservedBytes: 2 << 20,
		MaxReservations: 2, MaxRetainedReservations: 4, MaxSenderReservedBytes: 2 << 20,
		MaxSenderReservations: 2, MaxSenderRetained: 4, MaxTTL: time.Minute}
	attachments, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute, limits)
	if err != nil {
		t.Fatal(err)
	}
	mailbox := relayDeviceMailbox{gate: fixture.gate, authorize: authorizeStoredRelayDirectRoute,
		broker: &relayDeviceMailboxTestBroker{}, maxTTL: time.Minute, attachments: attachments,
		limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 4}}
	var handler http.Handler = newRelayMailboxHTTPHandler(mailbox, 4)
	var dropped atomic.Bool
	if resumeUpload {
		original := handler
		handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method == http.MethodPatch {
				writer = &dropAttachmentAcknowledgement{ResponseWriter: writer, dropped: &dropped}
			}
			original.ServeHTTP(writer, request)
		})
	}
	server, cert := newRelayAttachmentHTTPTestServer(t, handler)
	certificate := cert.Certificate[0]
	pin := sha256.Sum256(certificate)
	device := func(profileID, deviceID string, scopes relayRequestScope, key ed25519.PrivateKey) relayMailboxHTTPClientDevice {
		t.Helper()
		roster, err := loadRelayRoster(ctx, fixture.store.db, fixture.scope, profileID)
		if err != nil {
			t.Fatal(err)
		}
		privateKey, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return relayMailboxHTTPClientDevice{
			Expected: relaySessionClientExpectation{
				RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
				ProfileID: profileID, DeviceID: deviceID, RosterHead: roster.head,
				Scopes: scopes, Fingerprint: hex.EncodeToString(pin[:]),
			},
			DeviceKey: privateKey,
		}
	}
	permission := fixture.permission
	clientInput, err := json.Marshal(map[string]any{
		"attachments": true, "resumeUpload": resumeUpload, "origin": server.URL, "fixtureClockMs": fixture.now.UnixMilli(),
		"certPem":    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})),
		"sender":     device(permission.SenderID, permission.SenderDeviceID, relayDirectSend, newTestMemberSigner(71).device),
		"recipient":  device(permission.RecipientID, permission.RecipientDeviceID, relayDirectReceive, newTestMemberSigner(72).device),
		"envelopeId": strings.Repeat("7", 64), "expiresAtMs": fixture.now.Add(30 * time.Second).UnixMilli(),
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque attached message")),
	})
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "client", "windows", "tests", "dm-relay-mailbox-http-client.cjs")
	command := exec.CommandContext(ctx, node, script)
	hideWindow(command)
	command.Stdin = bytes.NewReader(clientInput)
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("PASS Relay attachment binary transport and offset recovery")) {
		t.Fatalf("Node attachment transport: %v\n%s", err, output)
	}
	if resumeUpload && !dropped.Load() {
		t.Fatal("first committed PATCH acknowledgement was not interrupted")
	}
	t.Log(strings.TrimSpace(string(output)))
}

func signInRelayAttachmentHTTPTestPeer(t *testing.T, ctx context.Context, peer *relayAttachmentHTTPTestPeer,
	fixture *managedAttachmentTestFixture, profileID, deviceID string, scopes relayRequestScope, key ed25519.PrivateKey,
	wantAttachmentCapability string) http.Header {
	t.Helper()
	roster, err := loadRelayRoster(ctx, fixture.store.db, fixture.scope, profileID)
	if err != nil {
		t.Fatal(err)
	}
	claim := relaySessionClaim{ProfileID: profileID, DeviceID: deviceID, RosterHead: roster.head, Scopes: scopes}
	var begin struct {
		Challenge relayDeviceChallenge `json:"challenge"`
	}
	challengeHeaders := readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
		"op": "begin", "profileId": claim.ProfileID, "deviceId": claim.DeviceID, "rosterHead": claim.RosterHead, "scopes": claim.Scopes,
	}), http.StatusOK, &begin)
	if challengeHeaders.Get("PawTalk-Attachment-References") != "" {
		t.Fatal("mailbox announced attachment references before authenticating the session")
	}
	if challengeHeaders.Get(relayMailboxStorageHeader) != "" {
		t.Fatal("mailbox announced storage before authenticating the session")
	}
	challenge := begin.Challenge
	if challenge.RelayID != fixture.scope.RelayID || challenge.GenerationID != fixture.scope.GenerationID ||
		challenge.ProfileID != claim.ProfileID || challenge.DeviceID != claim.DeviceID || challenge.RosterHead != claim.RosterHead ||
		challenge.Scopes != claim.Scopes || challenge.Nonce == "" || challenge.ExpiresMS <= challenge.IssuedMS {
		t.Fatal("mailbox returned a challenge outside the signed device scope")
	}
	binding, err := relayConnectionBinding(peer.connection)
	if err != nil {
		t.Fatal(err)
	}
	proof := signRelaySessionTestChallenge(t, relaySessionChallenge{
		Scope: fixture.scope, RuntimeID: challenge.RuntimeID, Claim: claim, Nonce: challenge.Nonce,
		IssuedMS: challenge.IssuedMS, ExpiresMS: challenge.ExpiresMS, binding: binding,
	}, key)
	var finished struct {
		Credential string `json:"credential"`
	}
	headers := readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{
		"op": "finish", "nonce": challenge.Nonce, "signature": proof,
	}), http.StatusOK, &finished)
	if finished.Credential == "" || headers.Get("PawTalk-Attachments") != wantAttachmentCapability ||
		headers.Get("PawTalk-Attachment-References") != wantAttachmentCapability {
		t.Fatal("mailbox did not return the expected credential and attachment capability")
	}
	peer.credential = finished.Credential
	peer.canResume = headers.Get("PawTalk-Attachment-Resume") == "1"
	return headers
}

func TestRelayMailboxSessionCapacityIsRetryable(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	fixture.gate.operations = newRelayOperations(fixture.gate.clock())
	fixture.gate.runtime.limits.MaxPending = 1
	fixture.gate.runtime.limits.MaxActive = 2
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 2))
	first, second := dial(ctx), dial(ctx)
	claim := fixture.claim
	begin := map[string]any{"op": "begin", "profileId": claim.ProfileID, "deviceId": claim.DeviceID,
		"rosterHead": claim.RosterHead, "scopes": claim.Scopes}
	var started struct {
		Challenge relayDeviceChallenge `json:"challenge"`
	}
	readRelayAttachmentHTTPTestResponse(t, first.post(t, ctx, begin), http.StatusOK, &started)
	binding, err := relayConnectionBinding(first.connection)
	if err != nil {
		t.Fatal(err)
	}
	challenge := started.Challenge
	proof := signRelaySessionTestChallenge(t, relaySessionChallenge{
		Scope: fixture.scope, RuntimeID: challenge.RuntimeID, Claim: claim, Nonce: challenge.Nonce,
		IssuedMS: challenge.IssuedMS, ExpiresMS: challenge.ExpiresMS, binding: binding,
	}, newTestMemberSigner(71).device)
	finish := map[string]any{"op": "finish", "nonce": challenge.Nonce, "signature": proof}
	var full map[string]string
	readRelayAttachmentHTTPTestResponse(t, first.post(t, ctx, finish), http.StatusServiceUnavailable, &full)
	if full["error"] != "unavailable" {
		t.Fatalf("active session capacity response = %v, want retryable unavailable", full)
	}
	var busy map[string]string
	readRelayAttachmentHTTPTestResponse(t, second.post(t, ctx, begin), http.StatusServiceUnavailable, &busy)
	if busy["error"] != "unavailable" {
		t.Fatalf("session capacity response = %v, want retryable unavailable", busy)
	}
	fixture.gate.runtime.discardCredential(fixture.senderToken)
	var admitted struct {
		Credential string `json:"credential"`
	}
	readRelayAttachmentHTTPTestResponse(t, first.post(t, ctx, finish), http.StatusOK, &admitted)
	if admitted.Credential == "" {
		t.Fatal("retry after capacity cleared did not authorize the original signed challenge")
	}
	begin["profileId"] = "not-an-authorized-profile"
	var denied map[string]string
	readRelayAttachmentHTTPTestResponse(t, second.post(t, ctx, begin), http.StatusForbidden, &denied)
	if denied["error"] != "denied" {
		t.Fatalf("unauthorized session response = %v, want denied", denied)
	}
	fixture.gate.operations.mu.Lock()
	busyCount := fixture.gate.operations.windows[1].counts[relayOperationBusy]
	authDeniedCount := fixture.gate.operations.windows[1].counts[relayOperationAuthDenied]
	fixture.gate.operations.mu.Unlock()
	if busyCount != 2 || authDeniedCount != 1 {
		t.Fatalf("operation counts busy=%d authDenied=%d, want two busy and one auth denial", busyCount, authDeniedCount)
	}
}

func TestRelayAttachmentHTTPResumesFromCommittedUploadPrefix(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	fixture.gate.runtime.discardCredential(fixture.senderToken)
	fixture.gate.runtime.discardCredential(fixture.readerToken)
	permission := fixture.permission
	data := bytes.Repeat([]byte{0x9f, 0x7e, 0x33, 0x08}, 32*1024+13)
	size := int64(len(data))
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: size, MaxReservedBytes: size, MaxReservations: 1,
		MaxRetainedReservations: 4, MaxSenderReservedBytes: size, MaxSenderReservations: 1, MaxSenderRetained: 4, MaxTTL: time.Minute}
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	attachments, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute, limits)
	if err != nil {
		t.Fatal(err)
	}
	mailbox := relayDeviceMailbox{gate: fixture.gate, broker: &relayDeviceMailboxTestBroker{}, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 4},
		attachments: attachments}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	senderKey, recipientKey := newTestMemberSigner(71).device, newTestMemberSigner(72).device
	openSender := func() *relayAttachmentHTTPTestPeer {
		t.Helper()
		peer := dial(ctx)
		signInRelayAttachmentHTTPTestPeer(t, ctx, peer, fixture, permission.SenderID, permission.SenderDeviceID,
			relayDirectSend, senderKey, "1")
		if !peer.canResume {
			t.Fatal("authenticated sender did not receive resume capability")
		}
		return peer
	}
	sender := openSender()
	envelopeID := strings.Repeat("4", 64)
	digest := sha256.Sum256(data)
	expiry := fixture.now.Add(30 * time.Second).UnixMilli()
	var reserved relayAttachmentHTTPReply
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, map[string]any{
		"op": "reserveAttachment", "requestId": strings.Repeat("6", 64), "recipientId": permission.RecipientID,
		"recipientDeviceId": permission.RecipientDeviceID, "envelopeId": envelopeID, "expiresAtMs": expiry,
		"ciphertextBytes": size, "digest": hex.EncodeToString(digest[:]),
	}), http.StatusOK, &reserved)
	if reserved.State != "reserved" || !validHexID(reserved.ObjectID, 64) {
		t.Fatalf("wrong reservation: %+v", reserved)
	}
	control := func(peer *relayAttachmentHTTPTestPeer, op string, status int, out any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": op, "objectId": reserved.ObjectID}), status, out)
	}
	expect := func(reply relayAttachmentUploadHTTPReply, state string, offset int64) {
		t.Helper()
		if reply.ObjectID != reserved.ObjectID || reply.State != state || reply.Offset != offset {
			t.Fatalf("wrong upload progress: %+v, expected %s at %d", reply, state, offset)
		}
	}
	const first = int64(64 * 1024)
	start := int64(0)
	var progress relayAttachmentUploadHTTPReply
	readRelayAttachmentHTTPTestResponse(t, sender.requestWithOffset(t, ctx, http.MethodPatch, "application/octet-stream",
		reserved.ObjectID, &start, data[:first]), http.StatusOK, &progress)
	expect(progress, "reserved", first)
	control(sender, "finishAttachmentUpload", http.StatusForbidden, nil)

	// Interrupt a real patch after the handler accepted its headers and read
	// part of the body. Its partial tail must not advance the durable cursor.
	if _, err := fmt.Fprintf(sender.connection, "PATCH %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"+
		"Content-Type: application/octet-stream\r\nContent-Length: %d\r\nExpect: 100-continue\r\n"+
		"PawTalk-Attachment-Id: %s\r\nPawTalk-Attachment-Offset: %d\r\n\r\n",
		relayMailboxHTTPPath, sender.credential, size-first, reserved.ObjectID, first); err != nil {
		t.Fatal(err)
	}
	continued, err := http.ReadResponse(sender.reader, &http.Request{Method: http.MethodPatch})
	if err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, continued, http.StatusContinue, nil)
	if _, err := sender.connection.Write(data[first : first+37]); err != nil {
		t.Fatal(err)
	}
	_ = sender.connection.Close()

	sender = openSender()
	control(sender, "attachmentUploadOffset", http.StatusOK, &progress)
	expect(progress, "reserved", first)
	committed := first
	readRelayAttachmentHTTPTestResponse(t, sender.requestWithOffset(t, ctx, http.MethodPatch, "application/octet-stream",
		reserved.ObjectID, &committed, data[first:]), http.StatusOK, &progress)
	expect(progress, "reserved", size)
	submit := map[string]any{"op": "submitWithAttachments", "recipientId": permission.RecipientID,
		"recipientDeviceId": permission.RecipientDeviceID, "envelopeId": envelopeID, "expiresAtMs": expiry,
		"ciphertext": base64.StdEncoding.EncodeToString([]byte("opaque ciphertext manifest")), "attachmentIds": []string{reserved.ObjectID}}
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, submit), http.StatusForbidden, nil)
	control(sender, "finishAttachmentUpload", http.StatusOK, &progress)
	expect(progress, "published", size)
	control(sender, "finishAttachmentUpload", http.StatusOK, &progress)
	expect(progress, "published", size)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, submit), http.StatusOK, nil)

	recipient := dial(ctx)
	signInRelayAttachmentHTTPTestPeer(t, ctx, recipient, fixture, permission.RecipientID, permission.RecipientDeviceID,
		relayDirectReceive, recipientKey, "1")
	control(recipient, "attachmentUploadOffset", http.StatusForbidden, nil)
	response := recipient.post(t, ctx, map[string]any{"op": "fetchAttachment", "senderId": permission.SenderID,
		"senderDeviceId": permission.SenderDeviceID, "envelopeId": envelopeID, "objectId": reserved.ObjectID, "offset": 0})
	defer response.Body.Close()
	checkRelayAttachmentHTTPTestDownload(t, response, 0, size)
	downloaded, err := io.ReadAll(response.Body)
	if err != nil || !bytes.Equal(downloaded, data) {
		t.Fatalf("resumed upload did not publish the exact ciphertext: %d bytes, %v", len(downloaded), err)
	}
}

func TestRelayAttachmentHTTPAuthenticatedTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	fixture.gate.runtime.discardCredential(fixture.senderToken)
	fixture.gate.runtime.discardCredential(fixture.readerToken)
	permission := fixture.permission
	senderKey, receiverKey := newTestMemberSigner(71).device, newTestMemberSigner(72).device
	broker := &relayDeviceMailboxTestBroker{}
	mailbox := relayDeviceMailbox{gate: fixture.gate, authorize: authorizeStoredRelayDirectRoute, broker: broker, maxTTL: time.Minute,
		limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 4,
			MaxRetainedReservations: 4}}
	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))
	unavailable := dial(ctx)
	signInRelayAttachmentHTTPTestPeer(t, ctx, unavailable, fixture, permission.SenderID, permission.SenderDeviceID,
		relayDirectSend, senderKey, "")

	ciphertext := bytes.Repeat([]byte{0x00, 0xaf, 0x9e, 0x7c}, relayAttachmentDownloadBlock/4+32)
	ciphertextDigest := sha256.Sum256(ciphertext)
	length := int64(len(ciphertext))
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	attachments, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute,
		relaypolicy.AttachmentLimits{MaxAttachmentBytes: length, MaxReservedBytes: length * 2, MaxReservations: 2,
			MaxRetainedReservations: 4, MaxSenderReservedBytes: length * 2, MaxSenderReservations: 2, MaxSenderRetained: 4,
			MaxTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	mailbox.attachments = attachments
	enabledHandler := newRelayMailboxHTTPHandler(mailbox, 4).(*relayMailboxHTTPHandler)
	var sharedSlotsOnUploadRejection atomic.Int32
	sharedSlotsOnUploadRejection.Store(-1)
	enabled := startRelayAttachmentHTTPTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodPatch {
			w = relayUploadBackpressureObserver{ResponseWriter: w, slots: enabledHandler.slots, used: &sharedSlotsOnUploadRejection}
		}
		enabledHandler.ServeHTTP(w, r)
	}))
	dialSender := func() *relayAttachmentHTTPTestPeer {
		peer := enabled(ctx)
		signInRelayAttachmentHTTPTestPeer(t, ctx, peer, fixture, permission.SenderID, permission.SenderDeviceID,
			relayDirectSend, senderKey, "1")
		return peer
	}
	dialReceiver := func() *relayAttachmentHTTPTestPeer {
		peer := enabled(ctx)
		signInRelayAttachmentHTTPTestPeer(t, ctx, peer, fixture, permission.RecipientID, permission.RecipientDeviceID,
			relayDirectReceive, receiverKey, "1")
		return peer
	}
	envelopeID := strings.Repeat("8", 64)
	expiry := fixture.now.Add(30 * time.Second).UnixMilli()
	attachmentExpiry := expiry + time.Second.Milliseconds()
	reserve := map[string]any{
		"op": "reserveAttachment", "requestId": strings.Repeat("1", 64),
		"recipientId": permission.RecipientID, "recipientDeviceId": permission.RecipientDeviceID,
		"envelopeId": envelopeID, "expiresAtMs": attachmentExpiry, "ciphertextBytes": length, "digest": hex.EncodeToString(ciphertextDigest[:]),
	}
	readRelayAttachmentHTTPTestResponse(t, unavailable.post(t, ctx, reserve), http.StatusForbidden, nil)
	reserve["op"] = "reserveAttachmentV2"
	readRelayAttachmentHTTPTestResponse(t, unavailable.post(t, ctx, reserve), http.StatusForbidden, nil)
	reserve["op"] = "reserveAttachment"
	fixture.gate.runtime.discardCredential(unavailable.credential)
	sender, receiver := dialSender(), dialReceiver()
	for _, test := range []struct {
		name, operation string
		revision        any
	}{
		{"null revision", "reserveAttachmentV2", nil},
		{"zero revision", "reserveAttachmentV2", 0},
		{"fractional revision", "reserveAttachmentV2", 1.5},
		{"unsafe revision", "reserveAttachmentV2", relayHostSafeInteger + 1},
		{"revision on legacy reserve", "reserveAttachment", permission.Revision},
	} {
		t.Run(test.name, func(t *testing.T) {
			peer := dialSender()
			defer fixture.gate.runtime.discardCredential(peer.credential)
			reserve["op"], reserve["routeRevision"] = test.operation, test.revision
			response := peer.post(t, ctx, reserve)
			if !response.Close {
				t.Fatal("malformed reservation did not close the HTTP session")
			}
			readRelayAttachmentHTTPTestResponse(t, response, http.StatusForbidden, nil)
		})
	}
	checkReservations := func(wantCount, wantBytes int64) {
		t.Helper()
		var count, reservedBytes int64
		if err := fixture.store.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(ciphertext_bytes), 0)
			FROM main.relay_attachments WHERE relay_id = ? AND generation_id = ?`,
			fixture.scope.RelayID, fixture.scope.GenerationID).Scan(&count, &reservedBytes); err != nil {
			t.Fatal(err)
		}
		if count != wantCount || reservedBytes != wantBytes {
			t.Fatalf("attachment quota after reservation: got %d/%d, want %d/%d", count, reservedBytes, wantCount, wantBytes)
		}
	}
	reserve["op"], reserve["routeRevision"] = "reserveAttachmentV2", permission.Revision+1
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reserve), http.StatusForbidden, nil)
	checkReservations(0, 0)
	reserve["routeRevision"] = permission.Revision
	var exact, replay relayAttachmentV2HTTPReply
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reserve), http.StatusOK, &exact)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reserve), http.StatusOK, &replay)
	if exact != replay || exact.State != "reserved" || exact.RouteRevision != permission.Revision || !validHexID(exact.ObjectID, 64) {
		t.Fatalf("exact reservation did not return the same authorized object on replay: %+v, %+v", exact, replay)
	}
	reserve["routeRevision"] = permission.Revision + 1
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reserve), http.StatusForbidden, nil)
	checkReservations(1, length)
	delete(reserve, "routeRevision")
	reserve["op"] = "reserveAttachment"
	type wireAttachment struct {
		ObjectID string `json:"objectId"`
		State    string `json:"state"`
	}
	var reservation wireAttachment
	var legacy map[string]json.RawMessage
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reserve), http.StatusOK, &legacy)
	if len(legacy) != 2 || json.Unmarshal(legacy["objectId"], &reservation.ObjectID) != nil ||
		json.Unmarshal(legacy["state"], &reservation.State) != nil ||
		reservation.ObjectID != exact.ObjectID || reservation.State != exact.State {
		t.Fatal("mailbox did not return the reserved attachment")
	}
	reserve["op"] = "reserveAttachmentV2"
	var versioned relayAttachmentV2HTTPReply
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reserve), http.StatusOK, &versioned)
	if versioned.ObjectID != reservation.ObjectID || versioned.State != reservation.State || versioned.RouteRevision != permission.Revision {
		t.Fatalf("versioned reservation did not return the same object and exact route: %+v", versioned)
	}
	reserve["op"] = "reserveAttachment"
	packet := []byte("synthetic attachment message packet")
	submit := map[string]any{
		"op": "submitWithAttachments", "recipientId": permission.RecipientID, "recipientDeviceId": permission.RecipientDeviceID,
		"envelopeId": envelopeID, "expiresAtMs": expiry, "ciphertext": base64.StdEncoding.EncodeToString(packet),
		"attachmentIds": []string{reservation.ObjectID},
	}

	// A valid sender on another session cannot change the size of the reservation.
	shortSender := dialSender()
	// Wait for 100 Continue before sending any bytes. This also proves that the
	// size mismatch is rejected without consuming the request body.
	if _, err := fmt.Fprintf(shortSender.connection, "PUT %s HTTP/1.1\r\nHost: %s\r\n"+
		"Content-Type: application/octet-stream\r\nContent-Length: %d\r\nExpect: 100-continue\r\n"+
		"Authorization: Bearer %s\r\nPawTalk-Attachment-Id: %s\r\n\r\n",
		relayMailboxHTTPPath, shortSender.connection.RemoteAddr(), length-1, shortSender.credential, reservation.ObjectID); err != nil {
		t.Fatal(err)
	}
	denied, err := http.ReadResponse(shortSender.reader, &http.Request{Method: http.MethodPut})
	if err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, denied, http.StatusForbidden, nil)
	fixture.gate.runtime.discardCredential(shortSender.credential)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, submit), http.StatusForbidden, nil)
	var published wireAttachment
	readRelayAttachmentHTTPTestResponse(t, sender.request(t, ctx, http.MethodPut, "application/octet-stream",
		reservation.ObjectID, ciphertext), http.StatusOK, &published)
	if published.ObjectID != reservation.ObjectID || published.State != "published" {
		t.Fatal("mailbox did not publish the reserved object")
	}

	fetch := map[string]any{
		"op": "fetchAttachment", "senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID,
		"envelopeId": envelopeID, "objectId": reservation.ObjectID, "offset": 0,
	}
	reference := map[string]any{
		"op": "fetchAttachmentReference", "senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID,
		"envelopeId": envelopeID, "objectId": reservation.ObjectID,
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, reference), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, fetch), http.StatusForbidden, nil)
	var submitted struct {
		Sequence string `json:"sequence"`
	}
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, submit), http.StatusOK, &submitted)
	if submitted.Sequence == "" {
		t.Fatal("mailbox did not accept the signed sender's attached envelope")
	}
	expectReference := func(peer *relayAttachmentHTTPTestPeer) {
		t.Helper()
		var result map[string]json.RawMessage
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, reference), http.StatusOK, &result)
		var value relayAttachmentReferenceHTTPReply
		if len(result) != 3 || json.Unmarshal(result["objectId"], &value.ObjectID) != nil ||
			json.Unmarshal(result["routeRevision"], &value.RouteRevision) != nil ||
			json.Unmarshal(result["expiresAtMs"], &value.ExpiresAtMS) != nil ||
			value.ObjectID != reservation.ObjectID || value.RouteRevision != permission.Revision || value.ExpiresAtMS != attachmentExpiry {
			t.Fatalf("mailbox returned unexpected attachment reference: %+v", result)
		}
	}
	expectReference(receiver)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reference), http.StatusForbidden, nil)
	reference["objectId"] = strings.Repeat("e", 64)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, reference), http.StatusForbidden, nil)
	reference["objectId"] = reservation.ObjectID

	// Hold the bulk admission slots directly so network scheduling and OS
	// socket buffers cannot affect the saturation check.
	overflowReceiver := dialReceiver()
	if cap(enabledHandler.transferSlots) != 2 {
		t.Fatal("the attachment handler did not reserve capacity for ordinary mailbox requests")
	}
	for range cap(enabledHandler.transferSlots) {
		enabledHandler.transferSlots <- struct{}{}
	}
	readRelayAttachmentHTTPTestResponse(t, overflowReceiver.post(t, ctx, fetch), http.StatusServiceUnavailable, nil)
	fixture.gate.runtime.discardCredential(overflowReceiver.credential)
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		overflowSender := dialSender()
		var offset *int64
		if method == http.MethodPatch {
			offset = new(int64(0))
		}
		sharedSlotsOnUploadRejection.Store(-1)
		response := overflowSender.requestWithOffset(t, ctx, method, "application/octet-stream", reservation.ObjectID, offset, ciphertext[:1])
		readRelayAttachmentHTTPTestResponse(t, response, http.StatusServiceUnavailable, nil)
		if used := sharedSlotsOnUploadRejection.Load(); used != 0 {
			t.Fatalf("%s bulk rejection used %d shared request slots, want zero", method, used)
		}
		fixture.gate.runtime.discardCredential(overflowSender.credential)
	}
	expectReference(receiver)
	var queuedReply relayMailboxCiphertextReply
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
		"op": "fetch", "senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID, "envelopeId": envelopeID,
	}), http.StatusOK, &queuedReply)
	if !bytes.Equal(queuedReply.Ciphertext, packet) || queuedReply.ExpiresAtMS != expiry {
		t.Fatal("saturated transfer slots affected the ordinary mailbox packet")
	}
	var reservedAgain wireAttachment
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, reserve), http.StatusOK, &reservedAgain)
	if reservedAgain != published {
		t.Fatal("saturated transfer slots affected an ordinary attachment control request")
	}
	for range cap(enabledHandler.transferSlots) {
		<-enabledHandler.transferSlots
	}

	foreign := enabled(ctx)
	foreign.credential = receiver.credential
	readRelayAttachmentHTTPTestResponse(t, foreign.post(t, ctx, fetch), http.StatusForbidden, nil)
	readRelayAttachmentHTTPTestResponse(t, foreign.post(t, ctx, reference), http.StatusForbidden, nil)

	firstDownload := receiver.post(t, ctx, fetch)
	defer firstDownload.Body.Close()
	checkRelayAttachmentHTTPTestDownload(t, firstDownload, 0, length)
	prefix := make([]byte, 127)
	if _, err := io.ReadFull(firstDownload.Body, prefix); err != nil {
		t.Fatal(err)
	}
	if err := receiver.connection.Close(); err != nil {
		t.Fatal(err)
	}
	receiver = dialReceiver()
	fetch["offset"] = len(prefix)
	resume := receiver.post(t, ctx, fetch)
	defer resume.Body.Close()
	checkRelayAttachmentHTTPTestDownload(t, resume, int64(len(prefix)), length)
	suffix, err := io.ReadAll(io.LimitReader(resume.Body, length+1))
	if err != nil || !bytes.Equal(append(prefix, suffix...), ciphertext) {
		t.Fatalf("resumed download did not match the reserved ciphertext: length %d, %v", len(prefix)+len(suffix), err)
	}

	packetDigest := sha256.Sum256(packet)
	for range cap(enabledHandler.transferSlots) {
		enabledHandler.transferSlots <- struct{}{}
		enabledHandler.slots <- struct{}{}
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
		"op": "acknowledge", "senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID,
		"envelopeId": envelopeID, "digest": hex.EncodeToString(packetDigest[:]),
	}), http.StatusOK, nil)
	for range cap(enabledHandler.transferSlots) {
		<-enabledHandler.slots
		<-enabledHandler.transferSlots
	}
	var sweep relaypolicy.DeviceMailboxCleanupSweep
	if count, err := mailbox.reconcile(ctx, &sweep, 4); count != 1 || err != nil {
		t.Fatalf("mailbox could not release the acknowledged broker packet: count %d, %v", count, err)
	}
	expectReference(receiver)

	// A pre-attachment client still uses the exact legacy JSON submit/fetch pair.
	plainEnvelope := strings.Repeat("9", 64)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, map[string]any{
		"op": "submit", "recipientId": permission.RecipientID, "recipientDeviceId": permission.RecipientDeviceID,
		"envelopeId": plainEnvelope, "expiresAtMs": expiry, "ciphertext": base64.StdEncoding.EncodeToString(packet),
	}), http.StatusOK, nil)
	var plainReply relayMailboxCiphertextReply
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, map[string]any{
		"op": "fetch", "senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID,
		"envelopeId": plainEnvelope,
	}), http.StatusOK, &plainReply)
	if !bytes.Equal(plainReply.Ciphertext, packet) || plainReply.ExpiresAtMS != expiry {
		t.Fatal("enabled attachment handling changed the ordinary mailbox reply")
	}
}

func checkRelayAttachmentHTTPTestDownload(t *testing.T, response *http.Response, offset, length int64) {
	t.Helper()
	if response.StatusCode != http.StatusOK || response.ContentLength != length-offset ||
		response.Header.Get("Content-Type") != "application/octet-stream" ||
		response.Header.Get("PawTalk-Attachment-Offset") != strconv.FormatInt(offset, 10) ||
		response.Header.Get("PawTalk-Attachment-Size") != strconv.FormatInt(length, 10) {
		t.Fatalf("attachment reply metadata does not match the requested range: status %d, length %d",
			response.StatusCode, response.ContentLength)
	}
}
