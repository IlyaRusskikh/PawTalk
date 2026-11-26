package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayFriendRequestTestBroker struct {
	record    *relaypolicy.BrokerFriendRequest
	key       string
	bytes     []byte
	gets      int
	deletes   int
	before    func()
	beforePut func() error
}

func (broker *relayFriendRequestTestBroker) Lookup(_ context.Context, key string) (*relaypolicy.BrokerFriendRequest, error) {
	if broker.record != nil && key != broker.key {
		return nil, errors.New("unexpected broker key")
	}
	return broker.record, nil
}

func (broker *relayFriendRequestTestBroker) PutIfAbsent(_ context.Context, key string, ciphertext []byte, expires time.Time) error {
	if broker.beforePut != nil {
		if err := broker.beforePut(); err != nil {
			return err
		}
	}
	if broker.record != nil {
		return errors.New("broker record already exists")
	}
	broker.key = key
	broker.bytes = bytes.Clone(ciphertext)
	broker.record = &relaypolicy.BrokerFriendRequest{Sequence: 41, CiphertextBytes: int64(len(ciphertext)),
		CiphertextDigest: sha256.Sum256(ciphertext), ExpiresAt: expires}
	return nil
}

func (broker *relayFriendRequestTestBroker) Get(_ context.Context, key string, sequence uint64, maxBytes int64) (*relaypolicy.FriendRequestBrokerDelivery, error) {
	broker.gets++
	if broker.before != nil {
		broker.before()
	}
	if broker.record == nil || key != broker.key || sequence != broker.record.Sequence ||
		maxBytes != broker.record.CiphertextBytes {
		return nil, errors.New("unbound broker read")
	}
	return &relaypolicy.FriendRequestBrokerDelivery{Sequence: sequence, Ciphertext: broker.bytes,
		ExpiresAt: broker.record.ExpiresAt}, nil
}

func (broker *relayFriendRequestTestBroker) Delete(_ context.Context, key string, sequence uint64) error {
	if broker.record == nil || key != broker.key || sequence != broker.record.Sequence {
		return errors.New("unexpected broker delete target")
	}
	broker.deletes++
	broker.record = nil
	broker.bytes = nil
	return nil
}

func (broker *relayFriendRequestTestBroker) ConfirmAbsent(_ context.Context, key string, expected relaypolicy.BrokerFriendRequest) error {
	if key != broker.key || expected.Sequence != 41 || broker.record != nil {
		return errors.New("broker payload absence was not confirmed")
	}
	return nil
}

type trackedRelayWriteConn struct {
	net.Conn
	entered chan struct{}
}

func (conn *trackedRelayWriteConn) Write(data []byte) (int, error) {
	if conn.entered != nil {
		close(conn.entered)
		conn.entered = nil
	}
	return conn.Conn.Write(data)
}

func TestRelayFriendRequestDispatchUsesHostRosterAndPinnedTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fixture := newRelayRosterTestFixture(t)
	proof := signTestRelayRoster(t, newTestMemberSigner(42).root, fixture.key, verifiedRelayRoster{}, fixture.now)
	roster := verifiedTestRelayRoster(t, proof)
	fixture.claim = relaySessionClaim{ProfileID: roster.profileID, DeviceID: proof.Approval.WriterDevice,
		RosterHead: roster.head, Scopes: relayRequestReceive}
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		if err := seedRelayAuthorityFriendRequest(ctx, tx, fixture); err != nil {
			return err
		}
		if err := relayAuthorityTestGrantMutation(fixture, "alternative-grant")(ctx, tx); err != nil {
			return err
		}
		decision, err := observeRelayRoster(ctx, tx, fixture.scope, roster.profileID, fixture.now, 15*time.Minute,
			4, proof, func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
				return nil
			})
		if err != nil || decision != relayRosterAccepted {
			return errors.New("failed to seed the recipient roster")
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
	envelope := relaypolicy.FriendRequestEnvelope{RequesterID: strings.Repeat("e", 64), RecipientID: roster.profileID,
		RequestID: "request", QueueExpiresAt: fixture.now.Add(15 * time.Minute), Ciphertext: []byte("synthetic ciphertext")}
	broker := &relayFriendRequestTestBroker{}
	clock := func() time.Time { return fixture.now }
	if _, err := relaypolicy.PublishReservedFriendRequest(ctx, fixture.store.db, broker, fixture.scope, clock, envelope); err != nil {
		t.Fatal(err)
	}
	window := relayRosterSessionWindow{Scope: fixture.scope, Head: roster.head, GrantID: "issuer-grant",
		Allowed: relayRequestReceive, ExpiresMS: fixture.now.Add(time.Minute).UnixMilli()}
	runtime := fixture.runtime(t, relayRosterSessionAuthority(func(context.Context, membershipIdentityQuery,
		relaypolicy.FriendCodeScope, relaySessionClaim, relayRequestScope, time.Time) (relayRosterSessionWindow, error) {
		return window, nil
	}))
	_, _, secret, _ := relayHostObservationFixture()
	observations, denyAt := 0, -1
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-012345abcdef",
		secret: secret, clock: clock,
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			observations++
			if request.Head != head {
				t.Fatal("delivery did not observe the sealed head")
			}
			if observations == denyAt {
				return relayHostObservationResponse{MAC: request.MAC}, nil
			}
			return validRelayHostTestResponse(t, secret, request), nil
		},
	}
	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
		SessionTicketsDisabled: true}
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
	t.Cleanup(func() { _ = listener.Close() })
	server, client := relaySessionTransportConnections(t, ctx, listener, serverConfig, clientConfig)
	otherServer, _ := relaySessionTransportConnections(t, ctx, listener, serverConfig, clientConfig)
	token := func(conn *tls.Conn) string {
		t.Helper()
		binding, err := relayConnectionBinding(conn)
		if err != nil {
			t.Fatal(err)
		}
		challenge, err := runtime.begin(fixture.claim, binding)
		if err != nil {
			t.Fatal(err)
		}
		return finishRelaySessionTestChallenge(t, runtime, fixture, challenge,
			signRelaySessionTestChallenge(t, challenge, fixture.key), binding, nil)
	}
	accepted := token(client)
	view := fixture.store.protectedStoreView("fixture-binding")
	doNotSend := func(context.Context, io.Writer, []byte, time.Time) error {
		t.Fatal("denied request reached the transport")
		return nil
	}
	unrelatedStore := newRelaySessionTestFixture(t).store
	foreignGate := *gate
	foreignGate.authority.db = unrelatedStore.db
	if err := foreignGate.dispatchFriendRequest(ctx, broker, server, accepted, envelope.RequesterID,
		envelope.RequestID, time.Time{}, doNotSend); !errors.Is(err, errRelayHostObservationDenied) || broker.gets != 0 {
		t.Fatalf("a different SQLite writer was allowed to read the broker: %v (%d reads)", err, broker.gets)
	}
	if err := gate.dispatchFriendRequest(ctx, broker, otherServer, accepted, envelope.RequesterID,
		envelope.RequestID, time.Time{}, doNotSend); !errors.Is(err, errRelaySessionDenied) || broker.gets != 0 {
		t.Fatalf("wrong TLS peer was allowed to read the broker: %v (%d reads)", err, broker.gets)
	}
	window.GrantID = "alternative-grant"
	alternative := token(client)
	if err := gate.dispatchFriendRequest(ctx, broker, server, alternative, envelope.RequesterID,
		envelope.RequestID, time.Time{}, doNotSend); !errors.Is(err, relaypolicy.ErrFriendRequestDeliveryDenied) || broker.gets != 0 {
		t.Fatalf("alternate grant was allowed to read the broker: %v (%d reads)", err, broker.gets)
	}
	window.GrantID = "issuer-grant"
	denyAt = observations + 2
	if err := gate.dispatchFriendRequest(ctx, broker, server, accepted, envelope.RequesterID,
		envelope.RequestID, time.Time{}, doNotSend); !errors.Is(err, errRelayHostObservationDenied) || broker.gets != 1 {
		t.Fatalf("forged host proof at handoff: %v (%d reads)", err, broker.gets)
	}

	priorDeadline := time.Now().Add(3 * time.Second)
	if err := server.SetWriteDeadline(priorDeadline); err != nil {
		t.Fatal(err)
	}
	err = gate.dispatchFriendRequest(ctx, broker, server, accepted, envelope.RequesterID, envelope.RequestID, priorDeadline,
		func(sendCtx context.Context, writer io.Writer, ciphertext []byte, expiresAt time.Time) error {
			if view.relayEffectFence().TryLock() {
				view.relayEffectFence().Unlock()
				t.Fatal("handoff lost the fence shared with the protected Community view")
			}
			if fixture.store.db.Stats().InUse != 0 || !expiresAt.Equal(broker.record.ExpiresAt) {
				t.Fatal("handoff holds a SQLite writer or changed the durable expiry")
			}
			deadline, ok := sendCtx.Deadline()
			if remaining := time.Until(deadline); !ok || remaining <= 0 || deadline.After(priorDeadline) {
				t.Fatal("handoff escaped the existing write deadline")
			}
			_, err := writer.Write(ciphertext)
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := client.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(envelope.Ciphertext))
	if _, err := io.ReadFull(client, ciphertext); err != nil || !bytes.Equal(ciphertext, envelope.Ciphertext) {
		t.Fatalf("TLS recipient did not receive the exact queued bytes: %v", err)
	}
	var reservations int
	if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM relay_friend_request_reservations").
		Scan(&reservations); err != nil || reservations != 1 {
		t.Fatalf("handoff changed unsettled durable state: %d, %v", reservations, err)
	}
	// A second transport with no reader cannot absorb the TLS record. The
	// caller cancels while the socket is under the handoff fence.
	blockedSocket, idleSocket := net.Pipe()
	defer blockedSocket.Close()
	defer idleSocket.Close()
	trackedSocket := &trackedRelayWriteConn{Conn: blockedSocket}
	blockedServer, idleClient := tls.Server(trackedSocket, serverConfig), tls.Client(idleSocket, clientConfig)
	handshake := make(chan error, 1)
	go func() { handshake <- blockedServer.HandshakeContext(ctx) }()
	if err := idleClient.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatal(err)
	}
	blockedToken := token(idleClient)
	writeCtx, cancelWrite := context.WithCancel(ctx)
	defer cancelWrite()
	entered := make(chan struct{})
	trackedSocket.entered = entered
	go func() {
		select {
		case <-entered:
			cancelWrite()
		case <-writeCtx.Done():
		}
	}()
	writeStarted := time.Now()
	err = gate.dispatchFriendRequest(writeCtx, broker, blockedServer, blockedToken, envelope.RequesterID, envelope.RequestID, time.Time{},
		func(_ context.Context, writer io.Writer, ciphertext []byte, _ time.Time) error {
			_, err := writer.Write(ciphertext)
			return err
		})
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || time.Since(writeStarted) >= 3*time.Second {
		t.Fatalf("cancelled TLS write did not unblock promptly while the peer was idle: %v", err)
	}
	if err := idleSocket.SetReadDeadline(time.Now().Add(time.Second)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err := idleSocket.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("partial TLS handoff did not close the stream: %v", err)
	}
	broker.before = runtime.stop
	if err := gate.dispatchFriendRequest(ctx, broker, server, accepted, envelope.RequesterID,
		envelope.RequestID, time.Time{}, doNotSend); !errors.Is(err, errRelayHostObservationDenied) || broker.gets != 4 {
		t.Fatalf("runtime stop during broker read allowed a handoff: %v (%d reads)", err, broker.gets)
	}
}
