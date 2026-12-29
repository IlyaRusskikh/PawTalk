package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type closureControlHTTPPeer struct {
	conn   *tls.Conn
	reader *bufio.Reader
	token  string
}

func TestClosureControlAuthenticatedPinnedHTTPS(t *testing.T) {
	publisher, terms, _, fixture := newDirectConsentPublisherFixture(t)
	ctx := t.Context()
	first, second := terms.route.First, terms.route.Second
	digest, err := terms.digest(publisher.limits.policy)
	if err != nil {
		t.Fatal(err)
	}
	key := relaypolicy.FriendRequestInboxKey{RequesterID: first.Device.ProfileID, RequestID: strings.Repeat("d", 64)}
	_, err = publisher.gate.change(ctx, strings.Repeat("c", 64), func(ctx context.Context, tx *sql.Tx) error {
		_, err := insertRelayDirectConsentOffer(ctx, tx, relayDirectConsentOffer{Key: key, Terms: terms, Digest: digest}, 4)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, actor := range []relayDirectRoutePairParticipant{first, second} {
		if _, err := publisher.confirm(ctx, terms, actor.Device, directConsentTestActor(actor)); err != nil {
			t.Fatal(err)
		}
	}
	if err := publisher.invalidate(ctx, terms.pair(), terms.fence, strings.Repeat("e", 64), directConsentTestActor(first)); err != nil {
		t.Fatal(err)
	}
	// The public HTTP path uses signed device sessions against the current
	// roster and live grant, not a fabricated credential or caller ID.
	authorizeSession := relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		claim relaySessionClaim, _ relayRequestScope, now time.Time) (relayRosterSessionWindow, error) {
		window := relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, ExpiresMS: now.Add(time.Minute).UnixMilli()}
		switch claim.ProfileID {
		case first.Device.ProfileID:
			window.GrantID, window.Allowed = first.GrantID, relayDirectSend|relayRequestSubmit
		case second.Device.ProfileID:
			window.GrantID, window.Allowed = second.GrantID, relayDirectReceive
		default:
			return relayRosterSessionWindow{}, errRelaySessionDenied
		}
		return window, nil
	})
	publisher.gate.runtime = fixture.runtime(t, authorizeSession)
	mailbox := relayDeviceMailbox{gate: publisher.gate, directConsent: &relayDirectConsentHTTPPolicy{limits: publisher.limits},
		closureControlCapacity: 1, broker: &relayDeviceMailboxTestBroker{}, authorize: authorizeConsentManagedRelayDirectRouteForStore(publisher.limits.policy, fixture.store),
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{}}
	server := httptest.NewUnstartedServer(newRelayMailboxHTTPHandler(mailbox, 4))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer func() { server.Close() }()
	pin := sha256.Sum256(server.Certificate().Raw)
	post := func(peer *closureControlHTTPPeer, body map[string]any) (int, []byte) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodPost, server.URL+relayMailboxHTTPPath, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		if peer.token != "" {
			request.Header.Set("Authorization", "Bearer "+peer.token)
		}
		if err := request.Write(peer.conn); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(peer.reader, request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, data
	}
	connect := func(actor relayDirectRoutePairParticipant, signer testMemberSigner, scopes relayRequestScope) *closureControlHTTPPeer {
		t.Helper()
		conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS13,
			InsecureSkipVerify: true, VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
					return errRelaySessionDenied
				}
				return nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		peer := &closureControlHTTPPeer{conn: conn, reader: bufio.NewReader(conn)}
		status, data := post(peer, map[string]any{"op": "begin", "profileId": actor.Device.ProfileID, "deviceId": actor.Device.DeviceID,
			"rosterHead": actor.RosterHead, "scopes": scopes})
		var begun struct {
			Challenge relayDeviceChallenge `json:"challenge"`
		}
		if status != http.StatusOK || json.Unmarshal(data, &begun) != nil || begun.Challenge.Nonce == "" {
			t.Fatalf("begin: %d %s", status, data)
		}
		binding, err := relayConnectionBinding(conn)
		if err != nil {
			t.Fatal(err)
		}
		challenge := relaySessionChallenge{Scope: fixture.scope, RuntimeID: begun.Challenge.RuntimeID,
			Claim: relaySessionClaim{ProfileID: actor.Device.ProfileID, DeviceID: actor.Device.DeviceID, RosterHead: actor.RosterHead, Scopes: scopes},
			Nonce: begun.Challenge.Nonce, IssuedMS: begun.Challenge.IssuedMS, ExpiresMS: begun.Challenge.ExpiresMS, binding: binding}
		status, data = post(peer, map[string]any{"op": "finish", "nonce": challenge.Nonce, "signature": signRelaySessionTestChallenge(t, challenge, signer.device)})
		var finished struct {
			Credential string `json:"credential"`
		}
		if status != http.StatusOK || json.Unmarshal(data, &finished) != nil || finished.Credential == "" {
			t.Fatalf("finish: %d %s", status, data)
		}
		peer.token = finished.Credential
		return peer
	}
	signers := map[string]testMemberSigner{fixture.permission.SenderID: fixture.senderSigner, fixture.permission.RecipientID: fixture.recipientSigner}
	sender := connect(first, signers[first.Device.ProfileID], relayDirectSend)
	receiver := connect(second, signers[second.Device.ProfileID], relayDirectReceive)
	ticket := strings.Repeat("2", 64)
	ciphertext := []byte("opaque authenticated encrypted closure fixture")
	expiry := fixture.now.Add(time.Minute).UnixMilli()
	submit := map[string]any{"op": "submitClosureControl", "recipientId": second.Device.ProfileID, "recipientDeviceId": second.Device.DeviceID,
		"consentDigest": digest, "ticket": ticket, "expiresAtMs": expiry, "ciphertext": base64.StdEncoding.EncodeToString(ciphertext)}
	want := func(peer *closureControlHTTPPeer, body map[string]any, expected int) {
		t.Helper()
		status, data := post(peer, body)
		if status != expected {
			t.Fatalf("%s: %d %s, expected %d", body["op"], status, data, expected)
		}
	}
	// An operator's physical quota is explicit. Retained anti-replay rows
	// consume it until the Relay generation is reset.
	filler := strings.Repeat("9", 64)
	if err := publisher.gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := ensureRelayClosureControl(ctx, tx); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO main.relay_closure_control
			(relay_id,generation_id,sender_id,sender_device_id,recipient_id,recipient_device_id,consent_digest,ticket,
			 sender_grant_id,recipient_grant_id,expires_at_ms,ciphertext,ciphertext_digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			fixture.scope.RelayID, fixture.scope.GenerationID, filler, filler, filler, filler, filler, filler,
			"filler-sender", "filler-recipient", expiry, []byte{1}, filler)
		return err
	}, nil); err != nil {
		t.Fatal(err)
	}
	want(sender, submit, http.StatusServiceUnavailable)
	if err := publisher.gate.withCurrentCommitted(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM main.relay_closure_control WHERE relay_id=? AND generation_id=? AND ticket=?`,
			fixture.scope.RelayID, fixture.scope.GenerationID, filler)
		return err
	}, nil); err != nil {
		t.Fatal(err)
	}
	want(sender, submit, http.StatusOK)
	// The SQL ticket survives an HTTPS listener and session-runtime restart. New sessions
	// prove the same current devices on new pinned TLS bindings.
	server.Close()
	publisher.gate.runtime = fixture.runtime(t, authorizeSession)
	server = httptest.NewUnstartedServer(newRelayMailboxHTTPHandler(mailbox, 4))
	server.EnableHTTP2 = false
	server.StartTLS()
	pin = sha256.Sum256(server.Certificate().Raw)
	sender = connect(first, signers[first.Device.ProfileID], relayDirectSend)
	receiver = connect(second, signers[second.Device.ProfileID], relayDirectReceive)
	want(sender, submit, http.StatusOK) // exact retry, no second ticket
	changed := map[string]any{}
	for k, v := range submit {
		changed[k] = v
	}
	changed["ticket"] = strings.Repeat("3", 64)
	want(sender, changed, http.StatusForbidden)
	changed["ticket"] = ticket
	changed["ciphertext"] = base64.StdEncoding.EncodeToString([]byte("different"))
	want(sender, changed, http.StatusForbidden)
	changed["ciphertext"] = base64.StdEncoding.EncodeToString(make([]byte, relayClosureControlMaxBytes+1))
	want(sender, changed, http.StatusForbidden)
	changed["ciphertext"] = submit["ciphertext"]
	changed["expiresAtMs"] = fixture.now.Add(11 * time.Minute).UnixMilli()
	want(sender, changed, http.StatusForbidden)
	changed["expiresAtMs"] = expiry
	changed["recipientDeviceId"] = fixture.sibling
	want(sender, changed, http.StatusForbidden)
	// A TLS-bound sender token is unusable on the receiver's connection.
	receiverToken := receiver.token
	receiver.token = sender.token
	want(receiver, map[string]any{"op": "pendingClosureControl"}, http.StatusForbidden)
	receiver.token = receiverToken
	status, data := post(receiver, map[string]any{"op": "pendingClosureControl"})
	var pending struct {
		Items []relayClosureControlTicket `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(data, &pending) != nil || len(pending.Items) != 1 || pending.Items[0].Ticket != ticket {
		t.Fatalf("pending: %d %s", status, data)
	}
	lookup := map[string]any{"op": "fetchClosureControl", "senderId": first.Device.ProfileID, "senderDeviceId": first.Device.DeviceID,
		"consentDigest": digest, "ticket": ticket}
	status, data = post(receiver, lookup)
	var fetched relayMailboxCiphertextReply
	if status != http.StatusOK || json.Unmarshal(data, &fetched) != nil || !bytes.Equal(fetched.Ciphertext, ciphertext) {
		t.Fatalf("fetch: %d %s", status, data)
	}
	ack := map[string]any{}
	for k, v := range lookup {
		ack[k] = v
	}
	ack["op"] = "ackClosureControl"
	wrongAck := map[string]any{}
	for k, v := range ack {
		wrongAck[k] = v
	}
	wrongAck["digest"] = strings.Repeat("0", 64)
	want(receiver, wrongAck, http.StatusForbidden)
	sum := sha256.Sum256(ciphertext)
	ack["digest"] = hex.EncodeToString(sum[:])
	want(receiver, ack, http.StatusOK)
	want(receiver, ack, http.StatusOK) // transport ACK is idempotent, not an E2EE application receipt
	want(receiver, lookup, http.StatusForbidden)
	status, data = post(receiver, map[string]any{"op": "pendingClosureControl"})
	if status != http.StatusOK || json.Unmarshal(data, &pending) != nil || len(pending.Items) != 0 {
		t.Fatalf("settled pending: %d %s", status, data)
	}
	// This separate table cannot restore the revoked normal DM/attachment route.
	want(sender, map[string]any{"op": "submit", "recipientId": second.Device.ProfileID, "recipientDeviceId": second.Device.DeviceID,
		"envelopeId": strings.Repeat("4", 64), "expiresAtMs": expiry, "ciphertext": submit["ciphertext"]}, http.StatusForbidden)
	var stored, ordinary int
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*) FROM relay_closure_control`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT count(*) FROM relay_device_mailbox`).Scan(&ordinary); err != nil {
		t.Fatal(err)
	}
	if stored != 1 || ordinary != 0 {
		t.Fatalf("control leaked into ordinary mailbox: control=%d ordinary=%d", stored, ordinary)
	}
	// A storage I/O failure cannot produce a positive transport result.
	if err := fixture.store.db.Close(); err != nil {
		t.Fatal(err)
	}
	status, data = post(sender, submit)
	if status == http.StatusOK {
		t.Fatalf("closed storage accepted control retry: %s", data)
	}
}
