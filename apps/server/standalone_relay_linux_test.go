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
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestLinuxStandaloneEmbeddedBrokerUsesExclusivePinnedPayload(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	scope, budget := testEmbeddedRelayBrokerConfig(t, "b")
	open := func(allowCreate bool) (*embeddedRelayBroker, func()) {
		t.Helper()
		payload, err := openLinuxStandaloneRelayPayload(dir, scope)
		if err != nil {
			t.Fatal(err)
		}
		broker, err := openEmbeddedRelayBroker(ctx, payload.brokerDir, scope, budget, 512, allowCreate)
		if err != nil {
			payload.close()
			t.Fatal(err)
		}
		return broker, func() {
			broker.Close()
			payload.close()
		}
	}
	broker, stop := open(true)
	if concurrent, err := openLinuxStandaloneRelayPayload(dir, scope); !errors.Is(err, errRelayPayloadBusy) {
		if concurrent.close != nil {
			concurrent.close()
		}
		stop()
		t.Fatalf("second launcher was not fenced from the active generation: %v", err)
	}
	key := relayJetStreamTestKey("descriptor-pinned local payload")
	err := broker.PutIfAbsent(ctx, key, []byte("test ciphertext"), time.Now().Add(time.Minute).Truncate(time.Millisecond))
	stop()
	if err != nil {
		t.Fatal(err)
	}
	broker, stop = open(false)
	defer stop()
	if row, err := broker.Lookup(ctx, key); err != nil || row == nil {
		t.Fatalf("reopened lease lost committed ciphertext: %v", err)
	}
}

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
	consent := standaloneConsentFixturePolicy()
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
		friendRequest: consent.friendRequest, signalPreKeys: consent.signalPreKeys, directConsent: consent.directConsent,
		broker: &relayFriendRequestTestBroker{},
		queue:  relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 256, MaxReservations: 2},
		maxTTL: time.Minute, maxInFlight: 2,
		attachments: &standaloneRelayAttachmentPolicy{limits: relaypolicy.AttachmentLimits{
			MaxAttachmentBytes: 64, MaxReservedBytes: 128, MaxReservations: 2, MaxRetainedReservations: 4,
			MaxSenderReservedBytes: 64, MaxSenderReservations: 1, MaxSenderRetained: 2, MaxTTL: time.Minute,
		}},
	}
	wrongBinding := binding
	wrongBinding.RuntimeID = strings.Repeat("9", len(binding.RuntimeID))
	if relay, stop, err := prepareStandaloneLinuxRelay(ctx, store, wrongBinding, genesis, dir, policy); err == nil {
		stop()
		t.Fatalf("wrong Manager binding composed a mailbox: %v", relay != nil)
	}
	if _, err := os.Lstat(filepath.Join(dir, relayPayloadDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unverified startup touched the room payload root: %v", err)
	}
	bindingJSON, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(relayStartupBindingEnv, string(bindingJSON))
	t.Setenv(relayStartupGenesisEnv, genesis)
	policy, exchangeDevices := enhancedManagedRelayExchangePolicy(t, policy, scope)
	ready := make(chan relayDeviceMailbox, 1)
	relayOwner := provisionedManagedRelayExchangeOwner(configuredStandaloneLinuxRelayOwner(policy), exchangeDevices, ready)
	ended := make(chan error, 1)
	go func() {
		ended <- serveStandaloneRuntimeForOwner(ctx, runtime, state, certificate, dir, relayOwner, listener)
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			if err := <-ended; err != nil {
				t.Error(err)
			}
		})
	}
	defer stop()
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
	request := func(method, path, body string, expected int, output any) (http.Header, *tls.Conn) {
		t.Helper()
		var connection *tls.Conn
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			connection, _ = info.Conn.(*tls.Conn)
		}}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, base+path, strings.NewReader(body))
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
		if _, err := io.Copy(io.Discard, reply.Body); err != nil {
			t.Fatal(err)
		}
		return reply.Header, connection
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
	beginHeaders, connection := request(http.MethodPost, relayMailboxHTTPPath, challenge, http.StatusOK, &reply)
	if reply.Challenge.RuntimeID != binding.RuntimeID || reply.Challenge.RelayID != binding.RelayID ||
		reply.Challenge.GenerationID != binding.Generation {
		t.Fatalf("mailbox challenge was not bound to the Manager launch: %+v", reply.Challenge)
	}
	if beginHeaders.Get("PawTalk-Attachments") != "" || beginHeaders.Get("PawTalk-Attachment-Resume") != "" ||
		beginHeaders.Get("PawTalk-Direct-Consent") != "" || beginHeaders.Get("PawTalk-Direct-Consent-Issue") != "" {
		t.Fatal("mailbox advertised attachment or consent capabilities before session authentication")
	}
	connectionBinding, err := relayConnectionBinding(connection)
	if err != nil {
		t.Fatal(err)
	}
	proof := signRelaySessionTestChallenge(t, relaySessionChallenge{
		Scope: scope, RuntimeID: binding.RuntimeID, Claim: claim, Nonce: reply.Challenge.Nonce,
		IssuedMS: reply.Challenge.IssuedMS, ExpiresMS: reply.Challenge.ExpiresMS, binding: connectionBinding,
	}, member.device)
	finish := fmt.Sprintf(`{"op":"finish","nonce":"%s","signature":"%s"}`, reply.Challenge.Nonce, proof)
	var signedIn struct{ Credential string }
	headers, finishConnection := request(http.MethodPost, relayMailboxHTTPPath, finish, http.StatusOK, &signedIn)
	if finishConnection != connection || signedIn.Credential == "" ||
		headers.Get("PawTalk-Attachments") != "1" || headers.Get("PawTalk-Attachment-Resume") != "1" {
		t.Fatal("authenticated mailbox did not advertise its Linux generation attachment store")
	}
	if headers.Get("PawTalk-Direct-Consent") != "1" || headers.Get("PawTalk-Direct-Consent-Issue") != "1" {
		t.Fatal("authenticated mailbox did not advertise its standalone durable issuer")
	}
	name, err := relayPayloadScopeName(scope)
	if err != nil {
		t.Fatal(err)
	}
	status, err := os.Lstat(filepath.Join(dir, relayPayloadDirectory, name, "active", "attachments"))
	if err != nil || !privateRelayPayloadDir(status) {
		t.Fatalf("attachment directory must be private to the fixture Server in the pinned generation: %v", err)
	}
	request(http.MethodPost, relayMailboxHTTPPath, strings.Replace(challenge, claim.ProfileID, strings.Repeat("8", 64), 1),
		http.StatusForbidden, nil)
	verifyManagedStandaloneRelayExchange(t, ctx, listener.Addr().String(), certificate, waitManagedRelayExchangeMailbox(t, ctx, ready), exchangeDevices)
	t.Log("native read-only Manager mount qualified the mailbox and its private generation attachment store alongside Community API 3 and LiveKit")
	if err := os.WriteFile(filepath.Join(dir, "mailbox-verified"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	waitLinuxRelayFixtureFile(t, ctx, filepath.Join(dir, "manager-withdrawn"))
	request(http.MethodPost, relayMailboxHTTPPath, challenge, http.StatusForbidden, nil)
	request(http.MethodGet, "/healthz", "", http.StatusOK, nil)
	request(http.MethodGet, "/api/v3/session/challenge", "", http.StatusOK, &protected)
	request(http.MethodGet, "/rtc/", "", http.StatusOK, nil)
	if lease, err := acquireRelayPayloadLease(dir); !errors.Is(err, errRelayPayloadBusy) {
		if lease != nil {
			_ = lease.close()
		}
		t.Fatalf("running Server must retain its lease after authority withdrawal: %v", err)
	}
	stop()
	lease, err := acquireRelayPayloadLease(dir)
	if err != nil {
		t.Fatal("the stopped runtime did not release its generation lease", err)
	}
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	t.Log("withdrawal denied the mailbox while Community and LiveKit remained healthy, and shutdown released the generation lease")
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
