package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Run only in the explicit two-container fixture with the real Manager in
// the ancestor namespace. Neither the fixture admission nor any fixture
// setting is compiled into the production Server executable.
func TestLinuxManagedStandaloneRelayAcrossPIDNamespaces(t *testing.T) {
	root := os.Getenv("PAWTALK_TEST_LINUX_STANDALONE_RELAY_ROOT")
	if root == "" {
		t.Skip("requires the isolated Linux standalone Relay fixture")
	}
	if !filepath.IsAbs(root) || os.Getpid() != 1 || os.Geteuid() != relayComposeServerID || os.Getegid() != relayComposeServerID {
		t.Fatal("expected Linux Server fixture to be isolated PID 1 as UID/GID 65532")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := filepath.Join(root, "work")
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
	store, err := openMembershipStore(filepath.Join(dir, "membership.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	member := newTestMemberSigner(1)
	owner := protectedSelfhostOwner{
		ProfileKey:   hex.EncodeToString(member.root.Public().(ed25519.PublicKey)),
		DeviceKey:    hex.EncodeToString(member.device.Public().(ed25519.PublicKey)),
		AgreementKey: testRecipientKey(t, 13), Nickname: "Standalone fixture", DeviceLabel: "Local device",
	}
	pending, err := prepareProtectedSelfhost(ctx, store, fingerprint, owner)
	if err != nil {
		t.Fatal(err)
	}
	runtime, _, err := pending.activate(ctx, store, signProtectedSelfhostFixture(t, pending.offer, fingerprint, owner.AgreementKey, member))
	if err != nil {
		t.Fatal(err)
	}
	binding, _, _, _ := relayHostObservationFixture()
	scope := relaypolicy.FriendCodeScope{RelayID: binding.RelayID, GenerationID: binding.Generation}
	genesis := strings.Repeat("d", 64)
	head, err := planRelayGenesis(ctx, scope, genesis)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := json.Marshal(map[string]any{"binding": binding, "head": head})
	if err != nil {
		t.Fatal(err)
	}
	temporaryPlan := filepath.Join(dir, "authority-plan.tmp")
	if err := os.WriteFile(temporaryPlan, plan, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temporaryPlan, filepath.Join(dir, "authority-plan.json")); err != nil {
		t.Fatal(err)
	}
	waitLinuxRelayFixtureFile(t, ctx, filepath.Join(dir, "manager-serving"))

	claim := relaySessionClaim{ProfileID: strings.Repeat("4", 64), DeviceID: strings.Repeat("5", 64),
		RosterHead: strings.Repeat("6", 64), Scopes: relayDirectReceive}
	policy := standaloneRelayPolicy{
		sessions: relaySessionLimits{MaxActive: 2, MaxPending: 2, ChallengeTTL: 10 * time.Second, SessionTTL: 20 * time.Second},
		authorize: func(_ context.Context, _ membershipIdentityQuery, askedScope relaypolicy.FriendCodeScope,
			asked relaySessionClaim, operations relayRequestScope, at time.Time) (relaySessionAuthority, error) {
			if askedScope != scope || asked != claim || operations != relayDirectReceive {
				return relaySessionAuthority{}, errRelaySessionDenied
			}
			return relaySessionAuthority{Scope: scope, Allowed: relayDirectReceive, GrantID: strings.Repeat("7", 64),
				DeviceKey: [ed25519.PublicKeySize]byte(member.device.Public().(ed25519.PublicKey)),
				ExpiresMS: at.Add(time.Minute).UnixMilli()}, nil
		},
		directRoute: func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope,
			relaypolicy.DeviceEnvelopeAddress, time.Time) (relayDirectRouteWindow, error) {
			return relayDirectRouteWindow{}, errRelayDirectRouteDenied
		},
		broker: &relayFriendRequestTestBroker{},
		queue:  relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		maxTTL: time.Minute, maxInFlight: 2,
	}
	ended := make(chan error, 1)
	go func() {
		ended <- serveStandaloneLinuxRelayListener(ctx, runtime, state, certificate, binding, genesis, policy, listener)
	}()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(state.Certificate)) {
		t.Fatal("invalid loopback standalone certificate")
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
	}}}
	defer client.CloseIdleConnections()
	base := "https://" + listener.Addr().String()
	for ctx.Err() == nil {
		reply, err := client.Get(base + "/healthz")
		if err == nil {
			reply.Body.Close()
			if reply.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := ctx.Err(); err != nil {
		t.Fatal("protected standalone did not become healthy", err)
	}
	request := func(method, path, body string, expected int, output any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		reply, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		if reply.StatusCode != expected {
			t.Fatalf("%s %s = %d, want %d", method, path, reply.StatusCode, expected)
		}
		if output != nil {
			if err := json.NewDecoder(reply.Body).Decode(output); err != nil {
				t.Fatal(err)
			}
		}
	}
	var protected protectedSessionChallenge
	request(http.MethodGet, "/api/v3/session/challenge", "", http.StatusOK, &protected)
	if protected.Protocol != 3 {
		t.Fatalf("Community did not serve API 3: %d", protected.Protocol)
	}
	request(http.MethodGet, "/rtc/", "", http.StatusOK, nil)
	challenge := fmt.Sprintf(`{"op":"begin","profileId":"%s","deviceId":"%s","rosterHead":"%s","scopes":%d}`,
		claim.ProfileID, claim.DeviceID, claim.RosterHead, claim.Scopes)
	var reply struct{ Challenge relayDeviceChallenge }
	request(http.MethodPost, relayMailboxHTTPPath, challenge, http.StatusOK, &reply)
	if reply.Challenge.RuntimeID != binding.RuntimeID || reply.Challenge.RelayID != binding.RelayID ||
		reply.Challenge.GenerationID != binding.Generation {
		t.Fatalf("mailbox challenge was not bound to the Manager launch: %+v", reply.Challenge)
	}
	request(http.MethodPost, relayMailboxHTTPPath, strings.Replace(challenge, claim.ProfileID, strings.Repeat("8", 64), 1),
		http.StatusForbidden, nil)
	t.Log("native read-only Manager mount qualified the exact mailbox launch with Community API 3 and LiveKit")
	if err := os.WriteFile(filepath.Join(dir, "mailbox-verified"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	waitLinuxRelayFixtureFile(t, ctx, filepath.Join(dir, "manager-withdrawn"))
	request(http.MethodPost, relayMailboxHTTPPath, challenge, http.StatusForbidden, nil)
	request(http.MethodGet, "/healthz", "", http.StatusOK, nil)
	request(http.MethodGet, "/api/v3/session/challenge", "", http.StatusOK, &protected)
	request(http.MethodGet, "/rtc/", "", http.StatusOK, nil)
	t.Log("mailbox denied after Manager withdrawal while standalone Community and LiveKit remained healthy")
}

func waitLinuxRelayFixtureFile(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("fixture did not publish %s", filepath.Base(path))
		case <-tick.C:
		}
	}
}
