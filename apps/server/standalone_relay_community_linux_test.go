//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestOptionalRelayOwnerCannotDelayCommunityOrOpenRelayBeforeQualification(t *testing.T) {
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
	profile := protectedSelfhostOwner{
		ProfileKey:   hex.EncodeToString(member.root.Public().(ed25519.PublicKey)),
		DeviceKey:    hex.EncodeToString(member.device.Public().(ed25519.PublicKey)),
		AgreementKey: testRecipientKey(t, 13), Nickname: "Community fixture", DeviceLabel: "Local device",
	}
	pending, err := prepareProtectedSelfhost(ctx, store, fingerprint, profile)
	if err != nil {
		t.Fatal(err)
	}
	runtime, _, err := pending.activate(ctx, store, signProtectedSelfhostFixture(t, pending.offer, fingerprint, profile.AgreementKey, member))
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	owner := func(ctx context.Context, _ *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		close(entered)
		select {
		case <-release:
			return nil, nil, errRelayHostObservationDenied
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	ended := make(chan error, 1)
	go func() {
		ended <- serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, dir, owner, listener)
	}()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("optional Relay owner was not started")
	}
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
		t.Fatal("Community waited for the Relay owner", err)
	}
	for _, check := range []struct {
		path string
		want int
	}{
		{"/api/v3/session/challenge", http.StatusOK},
		{"/rtc/", http.StatusOK},
		{relayMailboxHTTPPath, http.StatusNotFound},
		{relayEnrollmentPreparePath, http.StatusNotFound},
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
	close(release)
	// An owner failure must leave Community available and Relay absent.
	response, err := client.Get(base + "/api/v3/session/challenge")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("Relay failure affected Community: status %d", response.StatusCode)
	}
}
