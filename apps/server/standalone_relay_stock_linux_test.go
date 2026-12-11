//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestStockProtectedStandaloneDoesNotOpenRelayFromHostBindingAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	t.Setenv("PAWTALK_DATA_DIR", dir)
	previousPort, previousMedia := standalonePort, mediaAddress
	t.Cleanup(func() { standalonePort, mediaAddress = previousPort, previousMedia })
	standalonePort = reserveProtectedStartupPort(t)
	mediaAddress = fmt.Sprintf("http://127.0.0.1:%d", standalonePort+3)
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", standalonePort))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	state, err := createState("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	certificate, fingerprint, err := stateCertificate(state)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openMembershipStore(filepath.Join(dir, membershipDatabaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	member := newTestMemberSigner(1)
	owner := protectedSelfhostOwner{
		ProfileKey:   hex.EncodeToString(member.root.Public().(ed25519.PublicKey)),
		DeviceKey:    hex.EncodeToString(member.device.Public().(ed25519.PublicKey)),
		AgreementKey: testRecipientKey(t, 13), Nickname: "Stock fixture", DeviceLabel: "Local device",
	}
	pending, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	runtime, _, err := pending.activate(ctx, store, signProtectedSelfhostFixture(t, pending.offer, fingerprint, owner.AgreementKey, member))
	if err != nil {
		t.Fatal(err)
	}
	var before, after int
	const tableCount = `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'relay_%'`
	if err := store.db.QueryRowContext(ctx, tableCount).Scan(&before); err != nil {
		t.Fatal(err)
	}
	binding, _, _, _ := relayHostObservationFixture()
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := parseRelayStartupBinding(string(raw)); err != nil || parsed != binding {
		t.Fatal("test Host binding is not canonical")
	}
	t.Setenv(relayStartupBindingEnv, string(raw))
	ended := make(chan error, 1)
	go func() { ended <- serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, dir, nil, listener) }()
	var stopOnce sync.Once
	var stopErr error
	stop := func() { stopOnce.Do(func() { cancel(); stopErr = <-ended }) }
	defer func() {
		stop()
		if stopErr != nil {
			t.Error(stopErr)
		}
	}()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(state.Certificate)) {
		t.Fatal("invalid protected standalone certificate")
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	defer client.CloseIdleConnections()
	base := "https://" + listener.Addr().String()
	for ctx.Err() == nil {
		response, err := client.Get(base + "/healthz")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := ctx.Err(); err != nil {
		t.Fatal("Community did not become ready", err)
	}
	for _, check := range []struct {
		path string
		want int
	}{
		{"/api/v3/session/challenge", http.StatusOK},
		{"/rtc/", http.StatusOK},
		{relayCapabilityPath, http.StatusNotFound},
		{relayMailboxHTTPPath, http.StatusNotFound},
		{relayEnrollmentPreparePath, http.StatusNotFound},
		{relayInvitationUsePath, http.StatusNotFound},
		{relayOperatorIssuePath, http.StatusNotFound},
		{"/healthz", http.StatusOK},
	} {
		response, err := client.Get(base + check.path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != check.want {
			t.Fatalf("%s = %d, want %d", check.path, response.StatusCode, check.want)
		}
	}
	stop()
	if stopErr != nil {
		t.Fatal(stopErr)
	}
	if err := store.db.QueryRowContext(context.Background(), tableCount).Scan(&after); err != nil || after != before {
		t.Fatalf("stock no-owner diagnostic changed Relay schema: before=%d after=%d err=%v", before, after, err)
	}
}
