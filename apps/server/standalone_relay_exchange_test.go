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
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type managedRelayExchangeDevice struct {
	signer  testMemberSigner
	proof   relayRosterProof
	roster  verifiedRelayRoster
	grantID string
}

func TestManagedRelayRateLimitsKeepAcceptedFriendRequestDeliverable(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	fixture := newRelayRosterTestFixture(t)
	binding := testRelayStartupBinding(fixture)
	authority := startupRelayAuthority(fixture.store, binding)
	head, err := planRelayGenesis(ctx, fixture.scope, strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	testInstallRelayAuthorityGenesis(t, fixture, authority, head, nil)
	_, _, secret, _ := relayHostObservationFixture()
	host := &standaloneConsentFixtureHost{t: t, secret: secret, confirmed: head}
	policy, devices := enhancedManagedRelayExchangePolicy(t, standaloneConsentFixturePolicy(), fixture.scope)
	files, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	policy.attachments = &standaloneRelayAttachmentPolicy{files: files, limits: relaypolicy.AttachmentLimits{MaxAttachmentBytes: 32,
		MaxReservedBytes: 64, MaxReservations: 4, MaxRetainedReservations: 8, MaxSenderReservedBytes: 64,
		MaxSenderReservations: 4, MaxSenderRetained: 8, MaxTTL: time.Minute}}
	mailboxReady := make(chan relayDeviceMailbox, 1)
	owner := provisionedManagedRelayExchangeOwner(func(ctx context.Context, store *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		return prepareStandaloneRelay(ctx, store, binding, "", secret, host, policy)
	}, devices, mailboxReady)
	handler, stop, err := owner(ctx, fixture.store, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	verifyManagedStandaloneRelayExchange(t, ctx, server.Listener.Addr().String(), server.TLS.Certificates[0], <-mailboxReady, devices)
}

func enhancedManagedRelayExchangePolicy(t *testing.T, policy standaloneRelayPolicy, scope relaypolicy.FriendCodeScope) (standaloneRelayPolicy, [2]managedRelayExchangeDevice) {
	t.Helper()
	now := time.Now()
	var devices [2]managedRelayExchangeDevice
	for i, seed := range []byte{61, 62} {
		signer := newTestMemberSigner(seed)
		proof := signTestRelayRoster(t, signer.root, signer.device, verifiedRelayRoster{}, now)
		devices[i] = managedRelayExchangeDevice{signer: signer, proof: proof, roster: verifiedTestRelayRoster(t, proof),
			grantID: []string{"managed-exchange-first", "managed-exchange-second"}[i]}
	}
	legacyFixture := policy.authorize
	const exchangeScopes = relayRequestSubmit | relayRequestReceive | relayDirectSend | relayDirectReceive
	exchangeAuthority := relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery, candidate relaypolicy.FriendCodeScope,
		claim relaySessionClaim, scopes relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
		for _, device := range devices {
			if candidate == scope && claim.ProfileID == device.roster.profileID && claim.DeviceID == device.proof.Approval.WriterDevice &&
				claim.RosterHead == device.roster.head && scopes&exchangeScopes == scopes {
				return relayRosterSessionWindow{Scope: scope, Head: device.roster.head, GrantID: device.grantID,
					Allowed: exchangeScopes, ExpiresMS: at.Add(time.Minute).UnixMilli()}, nil
			}
		}
		return relayRosterSessionWindow{}, errRelaySessionDenied
	})
	policy.authorize = func(ctx context.Context, query membershipIdentityQuery, candidate relaypolicy.FriendCodeScope,
		claim relaySessionClaim, scopes relayRequestScope, at time.Time) (relaySessionAuthority, error) {
		for _, device := range devices {
			if claim.ProfileID == device.roster.profileID {
				return exchangeAuthority(ctx, query, candidate, claim, scopes, at)
			}
		}
		return legacyFixture(ctx, query, candidate, claim, scopes, at)
	}
	policy.sessions.MaxActive, policy.sessions.MaxPending = 6, 4
	policy.maxInFlight = 4
	policy.rosterPublication = &relayRosterPublicationPolicy{maxWindow: 15 * time.Minute, maxStoredProfiles: 4}
	return policy, devices
}

func provisionManagedRelayExchange(ctx context.Context, mailbox relayDeviceMailbox, devices [2]managedRelayExchangeDevice) error {
	gate := mailbox.gate
	now := gate.clock()
	_, err := gate.change(ctx, strings.Repeat("a", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, device := range devices {
			if err := relaypolicy.IssueGrant(ctx, tx, now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
				relaypolicy.GrantRequest{ID: device.grantID, ProfileID: device.roster.profileID, Source: relaypolicy.OperatorGrant,
					ExpiresAt: now.Add(5 * time.Minute)}); err != nil {
				return err
			}
		}
		return nil
	})
	return err
}

func provisionedManagedRelayExchangeOwner(owner standaloneRelayOwner, devices [2]managedRelayExchangeDevice,
	ready chan<- relayDeviceMailbox) standaloneRelayOwner {
	return func(ctx context.Context, store *membershipStore, roomDir string) (*relayMailboxHTTPHandler, func(), error) {
		handler, release, err := owner(ctx, store, roomDir)
		if err != nil {
			return nil, nil, err
		}
		if err := provisionManagedRelayExchange(ctx, handler.mailbox, devices); err != nil {
			release()
			return nil, nil, err
		}
		rate := standardRelayRequestRateLimits()
		rate.newDevice = 2 // One ordinary prekey claim and one first-contact packet.
		// Freeze only the test limiter's window. Signed deadlines still use
		// the real clock, and the fixture can exercise it under the race detector.
		now := time.Now()
		handler.requestRate = newRelayRequestRate(rate, func() time.Time { return now })
		ready <- handler.mailbox
		return handler, release, nil
	}
}

func waitManagedRelayExchangeMailbox(t *testing.T, ctx context.Context, ready <-chan relayDeviceMailbox) relayDeviceMailbox {
	t.Helper()
	select {
	case mailbox := <-ready:
		return mailbox
	case <-ctx.Done():
		t.Fatal("managed two-profile fixture did not get a verified mailbox", ctx.Err())
		return relayDeviceMailbox{}
	}
}

func waitManagedRelayFixtureMarker(t *testing.T, ctx context.Context, marker string) {
	t.Helper()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(marker); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("managed launch fixture marker not ready: %v", ctx.Err())
		}
	}
}

func managedRelayExchangePeer(t *testing.T, ctx context.Context, address string, certificate tls.Certificate) *relayAttachmentHTTPTestPeer {
	t.Helper()
	pin := sha256.Sum256(certificate.Certificate[0])
	root, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1",
		RootCAs: roots, NextProtos: []string{"http/1.1"}, VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin || state.Version != tls.VersionTLS13 ||
				(state.NegotiatedProtocol != "" && state.NegotiatedProtocol != "http/1.1") {
				return errors.New("managed exchange TLS identity changed")
			}
			return nil
		}}}
	connection, err := dialer.DialContext(ctx, "tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	secure := connection.(*tls.Conn)
	t.Cleanup(func() { _ = secure.Close() })
	deadline, _ := ctx.Deadline()
	if err := secure.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return &relayAttachmentHTTPTestPeer{connection: secure, reader: bufio.NewReader(secure), endpoint: "https://" + address + relayMailboxHTTPPath}
}

// The broker receives opaque fixture bytes, as it does for encrypted Clients.
// All authorization and custody changes use the managed TLS and SQLite paths.
func verifyManagedStandaloneRelayExchange(t *testing.T, ctx context.Context, address string, certificate tls.Certificate,
	mailbox relayDeviceMailbox, devices [2]managedRelayExchangeDevice) {
	t.Helper()
	gate := mailbox.gate
	scope := gate.authority.scope
	left, right := devices[0], devices[1]
	base := &managedAttachmentTestFixture{relaySessionTestFixture: &relaySessionTestFixture{store: gate.runtime.store, scope: scope}}
	peers := [2]*relayAttachmentHTTPTestPeer{}
	for i, device := range devices {
		peer := managedRelayExchangePeer(t, ctx, address, certificate)
		peers[i] = peer
		binding, err := relayConnectionBinding(peer.connection)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := relayRosterPublicationFrame(scope, device.grantID, device.roster.head, binding)
		if err != nil {
			t.Fatal(err)
		}
		var publication relayRosterPublicationResult
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": "publishRoster", "grantId": device.grantID,
			"roster": device.proof, "signature": b64.EncodeToString(ed25519.Sign(device.signer.device, frame))}), http.StatusOK, &publication)
		if publication.Decision != relayRosterAccepted || publication.RosterHead != device.roster.head {
			t.Fatalf("unexpected managed roster publication: %+v", publication)
		}
		signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.roster.profileID, device.proof.Approval.WriterDevice,
			relayRequestSubmit|relayRequestReceive|relayDirectSend|relayDirectReceive, device.signer.device, "1")
	}
	post := func(index int, request map[string]any, status int, result any) {
		t.Helper()
		readRelayAttachmentHTTPTestResponse(t, peers[index].post(t, ctx, request), status, result)
	}
	asWire := func(bytes []byte) string { return base64.StdEncoding.EncodeToString(bytes) }
	digest := func(data []byte) string { digest := sha256.Sum256(data); return hex.EncodeToString(digest[:]) }
	const acceptedStatus = http.StatusOK
	const deniedStatus = http.StatusForbidden
	requestID, envelopeID := strings.Repeat("e", 64), strings.Repeat("f", 64)
	expires := time.Now().Add(45 * time.Second).UnixMilli()
	message := []byte("opaque first DM ciphertext")
	submit := map[string]any{"op": "submit", "recipientId": right.roster.profileID, "recipientDeviceId": right.proof.Approval.WriterDevice,
		"envelopeId": envelopeID, "expiresAtMs": expires, "ciphertext": asWire(message)}
	post(0, submit, deniedStatus, nil)

	// The Relay verifies the real device signature over these public fixture
	// fields. The underlying Signal cryptographic exchange is tested separately.
	keyBytes := func(prefix byte, length int) string {
		return b64.EncodeToString(append([]byte{prefix}, bytes.Repeat([]byte{31}, length-1)...))
	}
	prekey := relaySignalPreKeyProof{Version: 1, RelayID: scope.RelayID, GenerationID: scope.GenerationID,
		ProfileID: right.roster.profileID, DeviceID: right.proof.Approval.WriterDevice, RosterHead: right.roster.head,
		ExpiresAtMS: time.Now().Add(time.Minute).UnixMilli(), RegistrationID: 21, SignalPublicKey: keyBytes(5, 33),
		SignedPreKeyID: 2, SignedPreKeyPublic: keyBytes(5, 33), SignedPreKeySignature: keyBytes(7, 64),
		ECPreKeyID: 3, ECPreKeyPublic: keyBytes(5, 33), PQPreKeyID: 4, PQPreKeyPublic: keyBytes(8, 1569),
		PQPreKeySignature: keyBytes(9, 64), Classification: "ordinary"}
	prekeyFrame, err := relaySignalPreKeyFrame(prekey)
	if err != nil {
		t.Fatal(err)
	}
	prekey.Signature = b64.EncodeToString(ed25519.Sign(right.signer.device, prekeyFrame))
	post(1, map[string]any{"op": "publishPreKey", "proof": prekey}, acceptedStatus, nil)
	var code relayIssuedFriendCode
	post(1, map[string]any{"op": "issueFriendCode", "codeId": strings.Repeat("9", 64)}, acceptedStatus, &code)
	var claimed struct{ Proof relaySignalPreKeyProof }
	post(0, map[string]any{"op": "claimPreKey", "recipientId": right.roster.profileID, "recipientDeviceId": right.proof.Approval.WriterDevice,
		"requestId": requestID, "friendCode": code.FriendCode}, acceptedStatus, &claimed)
	if claimed.Proof != prekey {
		t.Fatal("managed Relay changed the recipient's signed prekey publication")
	}
	identityKey := keyBytes(5, 33)
	identityFrame, err := signatureFrame(relaySignalIdentityDomain, "1", left.roster.profileID, left.proof.Approval.WriterDevice, left.roster.head, identityKey)
	if err != nil {
		t.Fatal(err)
	}
	identitySignature := b64.EncodeToString(ed25519.Sign(left.signer.device, identityFrame))
	request, response := []byte("opaque first-contact ciphertext"), []byte("opaque accepted contact ciphertext")
	friendSubmit := map[string]any{"op": "submitDeviceFriend", "recipientId": right.roster.profileID, "recipientDeviceId": right.proof.Approval.WriterDevice,
		"requestId": requestID, "friendCode": code.FriendCode, "expiresAtMs": expires, "ciphertext": asWire(request),
		"rosterHead": left.roster.head, "signalPublicKey": identityKey, "signature": identitySignature}
	var first, exactRetry struct {
		Sequence    string `json:"sequence"`
		ExpiresAtMS int64  `json:"expiresAtMs"`
	}
	post(0, friendSubmit, acceptedStatus, &first)
	post(0, friendSubmit, acceptedStatus, &exactRetry)
	if first.Sequence == "" || exactRetry != first {
		t.Fatal("the saturated device could not recover its exact first-contact receipt")
	}
	secondKey := prekey
	secondKey.ECPreKeyID, secondKey.PQPreKeyID = 5, 6
	secondFrame, err := relaySignalPreKeyFrame(secondKey)
	if err != nil {
		t.Fatal(err)
	}
	secondKey.Signature = b64.EncodeToString(ed25519.Sign(right.signer.device, secondFrame))
	post(1, map[string]any{"op": "publishPreKey", "proof": secondKey}, acceptedStatus, nil)
	var secondCode relayIssuedFriendCode
	post(1, map[string]any{"op": "issueFriendCode", "codeId": strings.Repeat("8", 64)}, acceptedStatus, &secondCode)
	blockedRequest := strings.Repeat("7", 64)
	post(0, map[string]any{"op": "claimPreKey", "recipientId": right.roster.profileID, "recipientDeviceId": right.proof.Approval.WriterDevice,
		"requestId": blockedRequest, "friendCode": secondCode.FriendCode}, http.StatusServiceUnavailable, nil)
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var count int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_signal_prekey_claims WHERE request_id=?`,
			blockedRequest).Scan(&count)
		if err == nil && count != 0 {
			t.Fatal("a refused claim consumed the recipient's key")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var received relayMailboxCiphertextReply
	post(1, map[string]any{"op": "fetchFriend", "senderId": left.roster.profileID, "requestId": requestID}, acceptedStatus, &received)
	if !bytes.Equal(received.Ciphertext, request) {
		t.Fatal("managed Relay delivered a different first-contact packet")
	}
	post(1, map[string]any{"op": "acknowledgeFriend", "senderId": left.roster.profileID, "requestId": requestID,
		"digest": digest(request)}, acceptedStatus, nil)
	var requests relaypolicy.FriendRequestCleanupSweep
	if count, err := mailbox.reconcileFriendRequests(ctx, &requests, 8); err != nil || count != 1 {
		t.Fatalf("managed request did not reconcile durably: count=%d err=%v", count, err)
	}
	post(1, map[string]any{"op": "submitFriendResolution", "requesterId": left.roster.profileID, "requestId": requestID,
		"expiresAtMs": expires, "ciphertext": asWire(response)}, acceptedStatus, nil)
	post(0, map[string]any{"op": "fetchFriendResolution", "requestId": requestID}, acceptedStatus, &received)
	if !bytes.Equal(received.Ciphertext, response) {
		t.Fatal("managed Relay delivered a different friendship response")
	}
	post(0, map[string]any{"op": "acknowledgeFriendResolution", "requestId": requestID, "digest": digest(response)}, acceptedStatus, nil)
	var resolutions relaypolicy.FriendResolutionCleanupSweep
	if count, err := mailbox.reconcileFriendResolutions(ctx, &resolutions, 8); err != nil || count != 1 {
		t.Fatalf("managed response did not reconcile durably: count=%d err=%v", count, err)
	}

	issue := map[string]any{"op": "issueDirectConsent", "requesterId": left.roster.profileID, "requestId": requestID}
	var offers [2]relayDirectConsentIssueReply
	post(0, issue, acceptedStatus, &offers[0])
	post(1, issue, acceptedStatus, &offers[1])
	if offers[0].Digest != offers[1].Digest || offers[0].PeerDeviceID != right.proof.Approval.WriterDevice ||
		offers[1].PeerDeviceID != left.proof.Approval.WriterDevice {
		t.Fatal("managed consent differed across exact devices")
	}
	confirmation := map[string]any{"op": "confirmDirectConsent", "digest": offers[0].Digest}
	var confirmed struct{ Committed bool }
	post(0, confirmation, acceptedStatus, &confirmed)
	if confirmed.Committed {
		t.Fatal("one consent opened a managed Relay route")
	}
	post(0, submit, deniedStatus, nil)
	post(1, confirmation, acceptedStatus, &confirmed)
	if !confirmed.Committed {
		t.Fatal("bilateral consent did not open the managed route")
	}
	var queued, repeated struct{ Sequence string }
	post(0, submit, acceptedStatus, &queued)
	post(0, submit, acceptedStatus, &repeated)
	if queued.Sequence == "" || queued != repeated {
		t.Fatalf("retry changed the managed queue sequence: %+v vs %+v", queued, repeated)
	}
	key := relaypolicy.DeviceEnvelopeKey{SenderID: left.roster.profileID, SenderDeviceID: left.proof.Approval.WriterDevice, EnvelopeID: envelopeID}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		record, err := relaypolicy.ReadDeviceEnvelope(ctx, tx, scope, gate.clock(), relaypolicy.DeviceEnvelopeAddress{
			DeviceEnvelopeKey: key, RecipientID: right.roster.profileID, RecipientDeviceID: right.proof.Approval.WriterDevice,
		})
		if err != nil || record.Sequence == 0 || record.CiphertextDigest != sha256.Sum256(message) {
			t.Fatalf("managed SQLite queue missing the exact durable ciphertext record: %+v, %v", record, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fetch := map[string]any{"op": "fetch", "senderId": key.SenderID, "senderDeviceId": key.SenderDeviceID, "envelopeId": key.EnvelopeID}
	post(0, fetch, deniedStatus, nil)
	post(1, fetch, acceptedStatus, &received)
	if !bytes.Equal(received.Ciphertext, message) {
		t.Fatal("managed Relay changed the queued ciphertext bytes")
	}
	fetch["op"], fetch["digest"] = "acknowledge", digest(message)
	post(1, fetch, acceptedStatus, nil)
	t.Log("managed Relay committed two signed rosters, a settled friendship and one deduplicated device delivery")
}
