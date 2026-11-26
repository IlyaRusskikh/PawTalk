package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const relaySessionClientFrameLimit = 2048

type relaySessionClientExpectation struct {
	RelayID      string            `json:"relayId"`
	GenerationID string            `json:"generationId"`
	ProfileID    string            `json:"profileId"`
	DeviceID     string            `json:"deviceId"`
	RosterHead   string            `json:"rosterHead"`
	Scopes       relayRequestScope `json:"scopes"`
	Fingerprint  string            `json:"fingerprint"`
}

type relaySessionClientProof struct {
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

func TestRelaySessionNodeClientTLS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not installed; run Relay client TLS verification on the Client verification host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture := newRelaySessionTestFixture(t)
	fixture.now = time.Now().Truncate(time.Millisecond)
	fixture.limits.ChallengeTTL = 10 * time.Second
	if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_session_test_authority SET expires_ms = ?",
		fixture.now.Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	runtime := fixture.runtime(t, nil)

	certificate, _, err := roomCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(certificate.Certificate[0])
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
	deviceKey, err := x509.MarshalPKCS8PrivateKey(fixture.key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	expectation := relaySessionClientExpectation{
		RelayID: fixture.scope.RelayID, GenerationID: fixture.scope.GenerationID,
		ProfileID: fixture.claim.ProfileID, DeviceID: fixture.claim.DeviceID, RosterHead: fixture.claim.RosterHead,
		Scopes: fixture.claim.Scopes, Fingerprint: hex.EncodeToString(pin[:]),
	}
	input, err := json.Marshal(struct {
		Port      int                           `json:"port"`
		CertPEM   string                        `json:"certPem"`
		DeviceKey []byte                        `json:"deviceKey"`
		Expected  relaySessionClientExpectation `json:"expected"`
	}{
		Port: listener.Addr().(*net.TCPAddr).Port, CertPEM: string(certPEM), DeviceKey: deviceKey, Expected: expectation,
	})
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "client", "windows", "tests", "dm-relay-session-client.cjs")
	command := exec.CommandContext(ctx, node, script)
	hideWindow(command)
	command.Stdin = bytes.NewReader(input)
	var diagnostics bytes.Buffer
	command.Stdout, command.Stderr = &diagnostics, &diagnostics
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var childErr error
	go func() {
		childErr = command.Wait()
		_ = listener.Close()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
		if childErr != nil {
			t.Errorf("Node TLS fixture: %v: %s", childErr, diagnostics.String())
		}
	}()

	serverConfig := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true}
	accept := func() (*tls.Conn, [32]byte) {
		t.Helper()
		socket, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		if err := socket.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		peer := tls.Server(socket, serverConfig)
		if err := peer.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		if peer.ConnectionState().Version != tls.VersionTLS13 {
			t.Fatal("Relay session fixture did not negotiate TLS 1.3")
		}
		binding, err := relayConnectionBinding(peer)
		if err != nil {
			t.Fatal(err)
		}
		return peer, binding
	}
	original, originalBinding := accept()
	other, otherBinding := accept()
	if originalBinding == otherBinding {
		t.Fatal("two separately negotiated connections produced the same Relay binding")
	}
	challenge, err := runtime.begin(fixture.claim, originalBinding)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(original).Encode(challenge.deviceChallenge()); err != nil {
		t.Fatal(err)
	}

	primaryReader := bufio.NewReaderSize(original, relaySessionClientFrameLimit)
	otherReader := bufio.NewReaderSize(other, relaySessionClientFrameLimit)
	var copiedProof relaySessionClientProof
	var issued string
	for index, attempt := range []struct {
		socket  *tls.Conn
		reader  *bufio.Reader
		binding [32]byte
		accept  bool
	}{
		{other, otherReader, otherBinding, false},
		{original, primaryReader, originalBinding, true},
		{original, primaryReader, originalBinding, false},
	} {
		line, err := attempt.reader.ReadSlice('\n')
		if err != nil {
			t.Fatal(err)
		}
		var proof relaySessionClientProof
		if err := json.Unmarshal(line, &proof); err != nil {
			t.Fatal(err)
		}
		if proof.Nonce != challenge.Nonce {
			t.Fatalf("attempt %d changed the original challenge nonce", index)
		}
		if index == 0 {
			copiedProof = proof
		} else if proof != copiedProof {
			t.Fatalf("attempt %d did not replay the same Node proof", index)
		}
		tx, err := fixture.store.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		session, err := runtime.finish(ctx, tx, proof.Nonce, proof.Signature, attempt.binding)
		_ = tx.Rollback()
		if attempt.accept {
			if err != nil || session == "" {
				t.Fatalf("Node proof failed on the original TLS connection: %v", err)
			}
			issued = session
		} else if !errors.Is(err, errRelaySessionDenied) || session != "" {
			t.Fatalf("attempt %d issued a credential for wrong connection or replay: %v", index, err)
		}
		if err := json.NewEncoder(attempt.socket).Encode(map[string]bool{"accepted": session != ""}); err != nil {
			t.Fatal(err)
		}
	}
	resolveRelaySessionTestCredential(t, runtime, fixture, issued, originalBinding, fixture.claim.Scopes, nil)
	resolveRelaySessionTestCredential(t, runtime, fixture, issued, otherBinding, fixture.claim.Scopes, errRelaySessionDenied)
	<-done
}
