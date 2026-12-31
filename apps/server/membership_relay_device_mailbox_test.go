package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayDeviceMailboxTestBroker struct {
	relayFriendRequestTestBroker
	deletes       int
	deleted       relaypolicy.BrokerFriendRequest
	confirmations int
}

func TestRelayDeviceMailboxRefusesIncompleteBrokerBudgetSchema(t *testing.T) {
	ctx := t.Context()
	fixture := newRelayRosterTestFixture(t)
	tx, err := fixture.store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, table := range []string{relayDeviceMailboxSlotsTable, relayDeviceMailboxBudgetTable} {
		if err := relaypolicy.EnsureSchema(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "DROP TABLE main."+table); err != nil {
			t.Fatal(err)
		}
		if err := ensureRelayDeviceMailbox(ctx, tx); !errors.Is(err, relaypolicy.ErrDeviceMailboxJournal) {
			t.Fatalf("missing %s in an already installed schema: %v", table, err)
		}
		if exists, err := relayResetTableExists(ctx, tx, table); err != nil || exists {
			t.Fatalf("missing table %s was silently reinstalled: %v, %v", table, exists, err)
		}
		if _, err := tx.ExecContext(ctx, "CREATE VIEW main."+table+" AS SELECT 1"); err != nil {
			t.Fatal(err)
		}
		if err := ensureRelayDeviceMailbox(ctx, tx); !errors.Is(err, relaypolicy.ErrDeviceMailboxJournal) {
			t.Fatalf("accepted view in place of %s: %v", table, err)
		}
		if _, err := tx.ExecContext(ctx, "DROP VIEW main."+table); err != nil {
			t.Fatal(err)
		}
	}
}

func (broker *relayDeviceMailboxTestBroker) Delete(_ context.Context, key string, sequence uint64) error {
	if broker.record == nil || broker.key != key || broker.record.Sequence != sequence {
		return errors.New("unbound broker delete")
	}
	broker.deletes++
	broker.deleted = *broker.record
	broker.record, broker.bytes = nil, nil
	return nil
}

func (broker *relayDeviceMailboxTestBroker) ConfirmAbsent(_ context.Context, key string, expected relaypolicy.BrokerFriendRequest) error {
	broker.confirmations++
	if broker.key != key || broker.record != nil || broker.deleted.Sequence == 0 ||
		broker.deleted.Sequence != expected.Sequence || broker.deleted.CiphertextBytes != expected.CiphertextBytes ||
		broker.deleted.CiphertextDigest != expected.CiphertextDigest || !broker.deleted.ExpiresAt.Equal(expected.ExpiresAt) {
		return errors.New("unconfirmed broker absence")
	}
	return nil
}

func TestRelayDeviceMailboxAuthenticatesExactAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture := newRelayRosterTestFixture(t)
	now := fixture.now
	var elapsed time.Duration
	clock := func() time.Time { return now.Add(elapsed) }
	sender := newTestMemberSigner(51)
	recipient := newTestMemberSigner(52)
	sibling := newTestMemberSigner(53).device
	senderProof := signTestRelayRoster(t, sender.root, sender.device, verifiedRelayRoster{}, now)
	recipientProof := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, now, sibling)
	senderRoster := verifiedTestRelayRoster(t, senderProof)
	recipientRoster := verifiedTestRelayRoster(t, recipientProof)
	scope := fixture.scope
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		for _, entry := range []struct {
			roster verifiedRelayRoster
			proof  relayRosterProof
			grant  string
		}{{senderRoster, senderProof, "sender-grant"}, {recipientRoster, recipientProof, "recipient-grant"}} {
			policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
			if err := relaypolicy.IssueGrant(ctx, tx, now, policy, relaypolicy.GrantRequest{
				ID: entry.grant, ProfileID: entry.roster.profileID, Source: relaypolicy.OperatorGrant,
				ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				return err
			}
			decision, err := observeRelayRoster(ctx, tx, scope, entry.roster.profileID, now, 15*time.Minute,
				4, entry.proof, func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil {
				return err
			}
			if decision != relayRosterAccepted {
				return errRelayRosterDenied
			}
		}
		return nil
	}
	head, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, head, mutation); err != nil {
		t.Fatal(err)
	}
	runtime := fixture.runtime(t, relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		askedScope relaypolicy.FriendCodeScope, claim relaySessionClaim, _ relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
		window := relayRosterSessionWindow{Scope: askedScope, Head: claim.RosterHead, ExpiresMS: at.Add(time.Minute).UnixMilli()}
		switch claim.ProfileID {
		case senderRoster.profileID:
			window.GrantID, window.Allowed = "sender-grant", relayDirectSend|relayRequestSubmit
		case recipientRoster.profileID:
			window.GrantID, window.Allowed = "recipient-grant", relayDirectReceive
		default:
			return relayRosterSessionWindow{}, errRelayRosterDenied
		}
		return window, nil
	}))
	_, _, secret, _ := relayHostObservationFixture()
	hostAvailable := true
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-012345abcdef", secret: secret,
		clock: clock, observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if !hostAvailable {
				return relayHostObservationResponse{}, errRelayHostObservationDenied
			}
			if request.Head != head {
				t.Fatal("wrong sealed queue authority")
			}
			return validRelayHostTestResponse(t, secret, request), nil
		}}
	gate.grantActivity = &relayGrantActivityBuffer{limit: authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	if err := gate.ensureGrantActivitySchema(ctx); err != nil {
		t.Fatal(err)
	}
	activity := func(profile, grant string) relaypolicy.GrantActivity {
		gate.grantActivity.mu.Lock()
		defer gate.grantActivity.mu.Unlock()
		return gate.grantActivity.pending[relayGrantActivityKey{profile, grant}]
	}
	broker := &relayDeviceMailboxTestBroker{}
	allowed := true
	routeExpiry := now.Add(time.Minute)
	routeRevision := int64(1)
	var routeDelay time.Duration
	senderID := senderProof.Approval.WriterDevice
	recipientID := recipientProof.Approval.WriterDevice
	mailbox := relayDeviceMailbox{gate: gate, broker: broker, maxTTL: time.Minute,
		limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		authorize: func(_ context.Context, _ membershipIdentityQuery, _ relaypolicy.FriendCodeScope,
			address relaypolicy.DeviceEnvelopeAddress, _ time.Time) (relayDirectRouteWindow, error) {
			if !allowed || address.SenderID != senderRoster.profileID || address.SenderDeviceID != senderID ||
				address.RecipientID != recipientRoster.profileID || address.RecipientDeviceID != recipientID {
				return relayDirectRouteWindow{}, errRelayDirectRouteDenied
			}
			elapsed += routeDelay
			return relayDirectRouteWindow{SenderGrantID: "sender-grant", RecipientGrantID: "recipient-grant", ExpiresAt: routeExpiry, Revision: routeRevision}, nil
		}}

	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true}
	clientConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1",
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
				return errors.New("wrong test peer certificate")
			}
			return nil
		}}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	startSession := func(roster verifiedRelayRoster, key ed25519.PrivateKey, access relayRequestScope) (*tls.Conn, *tls.Conn, string) {
		t.Helper()
		server, client := relaySessionTransportConnections(t, ctx, listener, serverConfig, clientConfig)
		binding, err := relayConnectionBinding(client)
		if err != nil {
			t.Fatal(err)
		}
		serverBinding, err := relayConnectionBinding(server)
		if err != nil || serverBinding != binding {
			t.Fatalf("mismatched client and Server bindings: %v", err)
		}
		claim := relaySessionClaim{ProfileID: roster.profileID, RosterHead: roster.head,
			DeviceID: publicKeyID(key.Public().(ed25519.PublicKey)), Scopes: access}
		grantID := "sender-grant"
		if roster.profileID == recipientRoster.profileID {
			grantID = "recipient-grant"
		}
		prior := activity(roster.profileID, grantID)
		wire, err := gate.beginDeviceSession(ctx, serverBinding, claim)
		if err != nil {
			t.Fatal(err)
		}
		if activity(roster.profileID, grantID) != prior {
			t.Fatal("unsigned authentication challenge renewed an admission grant")
		}
		challenge := relaySessionChallenge{Scope: relaypolicy.FriendCodeScope{RelayID: wire.RelayID, GenerationID: wire.GenerationID},
			RuntimeID: wire.RuntimeID, Claim: claim, Nonce: wire.Nonce, IssuedMS: wire.IssuedMS, ExpiresMS: wire.ExpiresMS, binding: binding}
		proof := signRelaySessionTestChallenge(t, challenge, key)
		token, err := gate.finishDeviceSession(ctx, serverBinding, wire.Nonce, proof)
		if err != nil || token == "" {
			t.Fatalf("Relay did not authorize the TLS device: %v", err)
		}
		if replay, err := gate.finishDeviceSession(ctx, serverBinding, wire.Nonce, proof); replay != "" || !errors.Is(err, errRelaySessionDenied) {
			t.Fatalf("Relay reissued device credentials: %v", err)
		}
		return server, client, token
	}
	bindingFor := func(conn *tls.Conn) [32]byte {
		t.Helper()
		binding, err := relayConnectionBinding(conn)
		if err != nil {
			t.Fatal(err)
		}
		return binding
	}
	senderServer, _, senderToken := startSession(senderRoster, sender.device, relayDirectSend)
	senderBinding := bindingFor(senderServer)
	hostAvailable = false
	denied, err := gate.beginDeviceSession(ctx, senderBinding, relaySessionClaim{ProfileID: senderRoster.profileID,
		RosterHead: senderRoster.head, DeviceID: senderID, Scopes: relayDirectSend})
	if denied.Nonce != "" || !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("Relay issued a challenge without current host authority: %v", err)
	}
	hostAvailable = true
	recipientServer, recipientClient, recipientToken := startSession(recipientRoster, recipient.device, relayDirectReceive)
	siblingServer, _, siblingToken := startSession(recipientRoster, sibling, relayDirectReceive)
	requestServer, _, requestToken := startSession(senderRoster, sender.device, relayRequestSubmit)
	if activity(senderRoster.profileID, "sender-grant").ConnectedMS != now.UnixMilli() ||
		activity(recipientRoster.profileID, "recipient-grant").ConnectedMS != now.UnixMilli() {
		t.Fatal("successful signed authentication did not record the exact issued grant")
	}
	key := relaypolicy.DeviceEnvelopeKey{SenderID: senderRoster.profileID, SenderDeviceID: senderID, EnvelopeID: strings.Repeat("e", 64)}
	packet := relayDeviceSubmission{RecipientID: recipientRoster.profileID, RecipientDeviceID: recipientID,
		EnvelopeID: key.EnvelopeID, ExpiresAt: now.Add(50 * time.Second), Ciphertext: []byte("opaque queued packet")}
	future := packet
	future.RouteRevision = 2
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, future); !errors.Is(err, errRelayDirectRouteDenied) || broker.record != nil {
		t.Fatalf("wrong expected revision admitted a new packet: %v", err)
	}
	if _, err := mailbox.submit(ctx, bindingFor(requestServer), requestToken, packet); !errors.Is(err, errRelaySessionDenied) || broker.record != nil {
		t.Fatalf("request-only token was allowed to submit a direct packet: %v", err)
	}
	tooLong := packet
	tooLong.ExpiresAt = now.Add(time.Minute + time.Millisecond)
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, tooLong); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) || broker.record != nil {
		t.Fatalf("packet bypassed the trusted queue lifetime: %v", err)
	}
	v2WithoutHostMigration := packet
	v2WithoutHostMigration.EnvelopeID = relaypolicy.DeviceEnvelopeV2Prefix + fmt.Sprintf("%012x", now.UnixMilli()) + strings.Repeat("a", 40)
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, v2WithoutHostMigration); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("admitted v2 packet before qualified broker and Host migration: %v", err)
	}
	var v2Reservations int
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_device_mailbox WHERE envelope_id = ?`,
		v2WithoutHostMigration.EnvelopeID).Scan(&v2Reservations); err != nil || v2Reservations != 0 {
		t.Fatalf("unavailable v2 stream left %d SQL reservations: %v", v2Reservations, err)
	}
	broker.beforePut = func() error { return errors.New("fixture delays first broker publication") }
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, packet); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeBrokerPending) ||
		activity(senderRoster.profileID, "sender-grant").SentMS != 0 {
		t.Fatalf("a pending reservation was counted as accepted sender activity: %v", err)
	}
	oldTTL := mailbox.maxTTL
	mailbox.maxTTL = 30 * time.Second
	novel := packet
	novel.EnvelopeID = strings.Repeat("b", 64)
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, novel); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) || broker.record != nil {
		t.Fatalf("new reservation bypassed the shorter queue retention: %v", err)
	}
	broker.beforePut = nil
	for range 2 {
		if sequence, err := mailbox.submit(ctx, senderBinding, senderToken, packet); err != nil || sequence != 41 {
			t.Fatalf("exact retry after tightening queue retention: sequence %d, error %v", sequence, err)
		}
	}
	if broker.record == nil || !broker.record.ExpiresAt.Equal(packet.ExpiresAt) || broker.record.CiphertextDigest != sha256.Sum256(packet.Ciphertext) {
		t.Fatal("shorter queue retention changed the original broker expiry or digest")
	}
	rewritten := packet
	rewritten.ExpiresAt = now.Add(mailbox.maxTTL)
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, rewritten); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeConflict) {
		t.Fatalf("the same identifier accepted a rewritten expiry within the new cap: %v", err)
	}
	rewritten = packet
	rewritten.Ciphertext = []byte("changed opaque queued packet")
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, rewritten); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeConflict) {
		t.Fatalf("the same identifier accepted a changed payload: %v", err)
	}
	allowed = false
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, packet); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("exact retry bypassed revoked route: %v", err)
	}
	allowed = true
	mailbox.maxTTL = oldTTL
	if activity(senderRoster.profileID, "sender-grant").SentMS != now.UnixMilli() ||
		activity(recipientRoster.profileID, "recipient-grant").ReceivedMS != 0 {
		t.Fatal("accepted send renewed the recipient or missed the exact sender grant")
	}
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, future); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("wrong expected revision admitted an existing packet: %v", err)
	}
	fenced := packet
	fenced.RouteRevision = 1
	if sequence, err := mailbox.submit(ctx, senderBinding, senderToken, fenced); err != nil || sequence != 41 {
		t.Fatalf("exact revision did not allow the same packet: %d, %v", sequence, err)
	}
	readdressed := packet
	readdressed.RecipientDeviceID = publicKeyID(sibling.Public().(ed25519.PublicKey))
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, readdressed); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("route authorization allowed another device: %v", err)
	}
	unexpected := func(context.Context, []byte, time.Time) error {
		t.Fatal("denied device reached the transport")
		return nil
	}
	if err := mailbox.dispatch(ctx, bindingFor(siblingServer), siblingToken, key, unexpected); err == nil || broker.gets != 0 {
		t.Fatalf("a different device of the same Friends profile accessed the broker: %v (%d reads)", err, broker.gets)
	}
	broker.before = func() { allowed = false }
	if err := mailbox.dispatch(ctx, bindingFor(recipientServer), recipientToken, key, unexpected); !errors.Is(err, errRelayDirectRouteDenied) || broker.gets != 1 {
		t.Fatalf("lost route allowed delivery after broker read: %v (%d reads)", err, broker.gets)
	}
	allowed = true
	broker.before = nil
	routeExpiry = now.Add(time.Second)
	if err := mailbox.dispatch(ctx, bindingFor(recipientServer), recipientToken, key,
		func(handoff context.Context, ciphertext []byte, deadline time.Time) error {
			cutoff, ok := handoff.Deadline()
			if !ok || time.Until(cutoff) > time.Second {
				t.Fatal("handoff exceeded the verified route window")
			}
			if !deadline.Equal(packet.ExpiresAt) {
				t.Fatal("transport did not carry original envelope expiry")
			}
			return writeRelayTLSFrame(handoff, recipientServer, time.Time{}, func(writer io.Writer) error {
				_, err := writer.Write(ciphertext)
				return err
			})
		}); err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := recipientClient.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len(packet.Ciphertext))
	if _, err := io.ReadFull(recipientClient, received); err != nil || !bytes.Equal(received, packet.Ciphertext) {
		t.Fatalf("recipient TLS did not receive the exact opaque bytes: %v", err)
	}
	if activity(recipientRoster.profileID, "recipient-grant").ReceivedMS != 0 {
		t.Fatal("delivery attempt renewed the recipient before an authenticated ACK")
	}
	digest := sha256.Sum256(packet.Ciphertext)
	if err := mailbox.acknowledge(ctx, bindingFor(siblingServer), siblingToken, key, digest); err == nil {
		t.Fatal("another device acknowledged the packet")
	}
	if err := mailbox.acknowledge(ctx, bindingFor(recipientServer), recipientToken, key, sha256.Sum256([]byte("different packet"))); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("wrong digest was accepted: %v", err)
	}
	allowed = false
	if err := mailbox.acknowledge(ctx, bindingFor(recipientServer), recipientToken, key, digest); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("removed route allowed settlement: %v", err)
	}
	allowed = true
	routeDelay = time.Second
	if err := mailbox.acknowledge(ctx, bindingFor(recipientServer), recipientToken, key, digest); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("route expired before settlement: %v", err)
	}
	routeDelay = 0
	elapsed = 0
	broker.before = func() {
		if err := mailbox.acknowledge(ctx, bindingFor(recipientServer), recipientToken, key, digest); err != nil {
			t.Fatal(err)
		}
	}
	if err := mailbox.dispatch(ctx, bindingFor(recipientServer), recipientToken, key, unexpected); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("settled packet reached the write after broker lookup: %v", err)
	}
	broker.before = nil
	if activity(recipientRoster.profileID, "recipient-grant").ReceivedMS != now.UnixMilli() {
		t.Fatal("the recipient's exact authenticated ACK was not recorded")
	}
	elapsed = time.Millisecond
	fixture.now = now.Add(elapsed)
	gate.grantInactivity = &relayGrantInactivity{
		policy:   relayGrantInactivityPolicy{idle: time.Millisecond, drain: time.Minute},
		coverage: relayInactivityCoverage{sinceMS: now.UnixMilli(), atMS: now.UnixMilli()},
	}
	freshInDrain := packet
	freshInDrain.EnvelopeID = strings.Repeat("6", 64)
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, freshInDrain); !errors.Is(err, errRelayIngressPaused) {
		t.Fatalf("new inbound message did not respect exact drain: %v", err)
	}
	if err := mailbox.acknowledge(ctx, bindingFor(recipientServer), recipientToken, key, digest); err != nil {
		t.Fatalf("duplicate acknowledgement did not converge: %v", err)
	}
	if sequence, err := mailbox.submit(ctx, senderBinding, senderToken, packet); err != nil || sequence != 41 {
		t.Fatalf("exact retry after settlement: %d, %v", sequence, err)
	}
	if activity(recipientRoster.profileID, "recipient-grant").ReceivedMS != now.UnixMilli() ||
		activity(senderRoster.profileID, "sender-grant").SentMS != now.UnixMilli() {
		t.Fatal("an exact retry advanced activity without a new mailbox operation")
	}
	var settled int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM relay_device_mailbox_ack").Scan(&settled); err != nil || settled != 1 {
		t.Fatalf("expected one durable acknowledgement: %d, %v", settled, err)
	}
	var queued int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM relay_device_mailbox").Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("settlement released the queued reservation before broker deletion: %d, %v", queued, err)
	}
	gate.grantInactivity = nil
	hostAvailable = false
	var sweep relaypolicy.DeviceMailboxCleanupSweep
	if _, err := mailbox.reconcile(ctx, &sweep, 1); !errors.Is(err, errRelayHostObservationDenied) ||
		broker.deletes != 0 || broker.confirmations != 0 {
		t.Fatalf("cleanup ran without current host authority: %v", err)
	}
	hostAvailable = true
	if count, err := mailbox.reconcile(ctx, &sweep, 1); err != nil || count != 1 || broker.deletes != 1 ||
		broker.confirmations != 1 || broker.record != nil {
		t.Fatalf("expected one confirmed broker removal: count=%d deletes=%d error=%v", count, broker.deletes, err)
	}
	if sequence, err := mailbox.submit(ctx, senderBinding, senderToken, packet); err != nil || sequence != 41 || broker.record != nil {
		t.Fatalf("released packet was republished or replay failed: sequence=%d error=%v", sequence, err)
	}
	if count, err := mailbox.reconcile(ctx, &sweep, 1); err != nil || count != 0 ||
		broker.deletes != 1 || broker.confirmations != 1 {
		t.Fatalf("cleanup did not converge: count=%d deletes=%d error=%v", count, broker.deletes, err)
	}
	routeRevision = 2
	fenced.EnvelopeID = strings.Repeat("a", 64)
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, fenced); !errors.Is(err, errRelayDirectRouteDenied) || broker.record != nil {
		t.Fatalf("stale expected revision admitted a new packet on the replacement route: %v", err)
	}
	previousReads := broker.gets
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, packet); !errors.Is(err, errRelayDirectRouteDenied) {
		t.Fatalf("old reservation passed with renewed route: %v", err)
	}
	if err := mailbox.dispatch(ctx, bindingFor(recipientServer), recipientToken, key, unexpected); !errors.Is(err, errRelayDirectRouteDenied) ||
		broker.gets != previousReads {
		t.Fatalf("renewed route exposed old reservation: %v, reads %d", err, broker.gets)
	}
	var bound int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM relay_device_mailbox_route_revision").Scan(&bound); err != nil || bound != 1 {
		t.Fatalf("unexpired release lost route binding: %d, %v", bound, err)
	}
	// The cleanup transaction can be exercised at expiry without advancing the fixture's host lease clock.
	if count, err := relaypolicy.ReconcileDeviceMailbox(ctx, fixture.store.db, broker, fixture.scope, packet.ExpiresAt, 1); err != nil || count != 1 {
		t.Fatalf("route-bound expiry did not clean up: count=%d error=%v", count, err)
	}
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM relay_device_mailbox_route_revision").Scan(&bound); err != nil || bound != 0 {
		t.Fatalf("expired envelope left route binding: %d, %v", bound, err)
	}
	fenced.RouteRevision = 2
	if sequence, err := mailbox.submit(ctx, senderBinding, senderToken, fenced); err != nil || sequence != 41 {
		t.Fatalf("current expected revision did not admit the new packet: %d, %v", sequence, err)
	}
	mailbox.maxTTL = 30 * time.Second
	elapsed = fenced.ExpiresAt.Sub(now)
	fixture.now = now.Add(elapsed)
	if _, err := mailbox.submit(ctx, senderBinding, senderToken, fenced); !errors.Is(err, relaypolicy.ErrDeviceEnvelopeUnavailable) {
		t.Fatalf("exact retry extended original expiry: %v", err)
	}
}
