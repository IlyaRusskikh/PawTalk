package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func relaySessionTransportConnections(t *testing.T, ctx context.Context, listener *net.TCPListener,
	serverConfig, clientConfig *tls.Config) (*tls.Conn, *tls.Conn) {
	t.Helper()
	var dialer net.Dialer
	clientSocket, err := dialer.DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientSocket.Close() })
	due, _ := ctx.Deadline()
	if err := listener.SetDeadline(due); err != nil {
		t.Fatal(err)
	}
	serverSocket, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverSocket.Close() })
	server := tls.Server(serverSocket, serverConfig)
	client := tls.Client(clientSocket, clientConfig)
	if _, err := relayConnectionBinding(client); !errors.Is(err, errRelaySessionDenied) {
		t.Fatalf("expected unnegotiated TLS connection to be denied, got %v", err)
	}
	serverHandshake := make(chan error, 1)
	go func() { serverHandshake <- server.HandshakeContext(ctx) }()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-serverHandshake; err != nil {
		t.Fatal(err)
	}
	return server, client
}

func relaySessionTransportBindings(t *testing.T, ctx context.Context, listener *net.TCPListener,
	serverConfig, clientConfig *tls.Config) (serverBinding, clientBinding [32]byte) {
	t.Helper()
	server, client := relaySessionTransportConnections(t, ctx, listener, serverConfig, clientConfig)
	serverBinding, err := relayConnectionBinding(server)
	if err != nil {
		t.Fatal(err)
	}
	clientBinding, err = relayConnectionBinding(client)
	if err != nil {
		t.Fatal(err)
	}
	if serverBinding == [32]byte{} || clientBinding != serverBinding {
		t.Fatal("the real TLS peers must derive identical, nonzero Relay exporters")
	}
	return serverBinding, clientBinding
}

func TestRelaySessionBindingAcrossLoopbackTLSConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.Certificate[0])
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	serverConfig := &tls.Config{MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true}
	clientConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1",
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
				return errors.New("loopback peer does not have the fixture certificate")
			}
			return nil
		}}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	firstServer, firstClient := relaySessionTransportBindings(t, ctx, listener, serverConfig, clientConfig)
	secondServer, secondClient := relaySessionTransportBindings(t, ctx, listener, serverConfig, clientConfig)
	if firstServer == secondServer {
		t.Fatal("two independently negotiated connections to the pinned peer shared a Relay exporter")
	}

	devicePublic, devicePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := relaypolicy.FriendCodeScope{RelayID: strings.Repeat("a", 64), GenerationID: strings.Repeat("b", 64)}
	claim := relaySessionClaim{ProfileID: strings.Repeat("c", 64), DeviceID: strings.Repeat("d", 64),
		RosterHead: strings.Repeat("e", 64), Scopes: relayRequestSubmit | relayRequestReceive}
	now := time.Now().Truncate(time.Millisecond)
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "relay-session-transport.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, `CREATE TABLE fixture_device (
		relay TEXT, generation TEXT, profile TEXT, device TEXT, roster TEXT,
		key BLOB NOT NULL, allowed INTEGER NOT NULL, expires INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO fixture_device VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		scope.RelayID, scope.GenerationID, claim.ProfileID, claim.DeviceID, claim.RosterHead,
		[]byte(devicePublic), claim.Scopes, now.Add(time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	runtime, err := newRelaySessionRuntime(&membershipStore{db: db}, scope, relaySessionLimits{
		MaxPending: 2, MaxActive: 2, ChallengeTTL: 5 * time.Second, SessionTTL: 30 * time.Second,
	}, func() time.Time { return now }, func(ctx context.Context, query membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		claim relaySessionClaim, required relayRequestScope, at time.Time) (relaySessionAuthority, error) {
		var key []byte
		authority := relaySessionAuthority{Scope: scope}
		err := query.QueryRowContext(ctx, `SELECT key, allowed, expires FROM fixture_device
			WHERE relay = ? AND generation = ? AND profile = ? AND device = ? AND roster = ?
			AND (allowed & ?) = ? AND expires > ?`, scope.RelayID, scope.GenerationID,
			claim.ProfileID, claim.DeviceID, claim.RosterHead, required, required, at.UnixMilli()).
			Scan(&key, &authority.Allowed, &authority.ExpiresMS)
		if err != nil {
			return relaySessionAuthority{}, err
		}
		if len(key) != ed25519.PublicKeySize {
			return relaySessionAuthority{}, errRelaySessionDenied
		}
		copy(authority.DeviceKey[:], key)
		return authority, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.stop)
	challenge, err := runtime.begin(claim, firstServer)
	if err != nil {
		t.Fatal(err)
	}
	deviceProof := func(peerBinding [32]byte) string {
		clientChallenge := challenge
		clientChallenge.binding = peerBinding
		frame, err := clientChallenge.frame()
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(ed25519.Sign(devicePrivate, frame))
	}
	proof := deviceProof(firstClient)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if token, err := runtime.finish(ctx, tx, challenge.Nonce, deviceProof(secondClient), firstServer); token != "" || !errors.Is(err, errRelaySessionDenied) {
		t.Fatalf("proof signed for another connection must fail on the original connection: %v", err)
	}
	if token, err := runtime.finish(ctx, tx, challenge.Nonce, proof, secondServer); token != "" || !errors.Is(err, errRelaySessionDenied) {
		t.Fatalf("original device proof must fail on another connection: %v", err)
	}
	token, err := runtime.finish(ctx, tx, challenge.Nonce, proof, firstServer)
	if err != nil || token == "" {
		t.Fatalf("original proof must succeed on its own TLS connection: %v", err)
	}
	if got, err := runtime.resolve(ctx, tx, token, secondServer, relayRequestReceive); got != (relaySessionClaim{}) || !errors.Is(err, errRelaySessionDenied) {
		t.Fatalf("token must fail on another connection: %v", err)
	}
	want := claim
	want.Scopes = relayRequestReceive
	if got, err := runtime.resolve(ctx, tx, token, firstServer, relayRequestReceive); got != want || err != nil {
		t.Fatalf("original connection did not retain its receive scope: %v", err)
	}
}
