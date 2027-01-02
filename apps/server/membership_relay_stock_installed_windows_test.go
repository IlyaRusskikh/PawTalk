//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// The alias is installed only on a disposable hosted runner. It makes the
// ordinary public-address route locally reachable; it does not test Internet
// routing. The Client still validates a public DNS origin, every resolved
// address, and the TLS pin.
const stockInstalledRelayAlias = "11.254.255.253"
const stockInstalledRelayName = "relay.pawtalk.net"

func stockInstalledRelayCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: stockInstalledRelayName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{stockInstalledRelayName}}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func prepareStockInstalledRelayBroker(t *testing.T, ctx context.Context, mailbox *relayDeviceMailbox) {
	t.Helper()
	// The combined fixture wraps the real broker for packet inspection in other
	// tests. The installed run must expose the production broker itself to the
	// HTTP handler so its validated persistent storage class is announced.
	combined := prepareNativeCombinedFirstContactBroker(t, ctx, mailbox)
	mailbox.broker = combined.(*relayNativeCombinedFirstContactBroker).embeddedRelayBroker
}

func TestStockInstalledRelayAuthenticatesPersistentStorage(t *testing.T) {
	ctx := t.Context()
	scope, _ := testEmbeddedRelayBrokerConfig(t, "b")
	publisher, terms, _, fixture := newDirectConsentSessionTestFixture(t, scope)
	limits := relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 512,
		MaxReservations: 4, MaxRetainedReservations: 8}
	mailbox := relayDeviceMailbox{gate: publisher.gate, maxTTL: time.Minute,
		authorize: authorizeStoredRelayDirectRoute, limits: limits,
		friendRequests: &relayFriendRequestPolicy{limits: limits}}
	prepareStockInstalledRelayBroker(t, ctx, &mailbox)
	peer := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 4))(ctx)
	device := terms.pair().first
	base := &managedAttachmentTestFixture{relaySessionTestFixture: fixture.relaySessionTestFixture}
	headers := signInRelayAttachmentHTTPTestPeer(t, ctx, peer, base, device.ProfileID, device.DeviceID,
		relayDirectSend, directConsentTestDeviceKey(t, device.DeviceID), "")
	if got := headers.Values(relayMailboxStorageHeader); len(got) != 1 || got[0] != "persistent" {
		t.Fatalf("authenticated stock Relay storage announcement = %q, want [persistent]", got)
	}
	maxAge := headers.Values(relayMailboxSessionMaxAgeHeader)
	if len(maxAge) != 1 {
		t.Fatalf("authenticated stock Relay session lifetime announcement = %q", maxAge)
	}
	if age, err := strconv.ParseInt(maxAge[0], 10, 64); err != nil || age <= 0 || age > int64(time.Hour/time.Millisecond) {
		t.Fatalf("invalid authenticated Relay session lifetime = %q: %v", maxAge[0], err)
	}
}

func TestStockInstalledFriendsRelayWindows(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("CI") != "true" ||
		os.Getenv("PAWTALK_FRIENDS_STOCK_QA") != "qualified-native-candidate" ||
		os.Getenv("PAWTALK_FRIENDS_STOCK_RELAY_E2E") != "1" {
		t.Skip("explicit hosted stock Friends Relay qualification required")
	}
	installed := os.Getenv("PAWTALK_FRIENDS_STOCK_INSTALLED")
	first := os.Getenv("PAWTALK_FRIENDS_STOCK_PROFILE_ONE")
	second := os.Getenv("PAWTALK_FRIENDS_STOCK_PROFILE_TWO")
	sibling := os.Getenv("PAWTALK_DM03_INSTALLED_SIBLING_PROFILE")
	for _, candidate := range []string{installed, first, second} {
		if !filepath.IsAbs(candidate) {
			t.Fatal("installed package and both independent profiles require absolute paths")
		}
	}
	if first == second {
		t.Fatal("stock Relay qualification requires independent Client profiles")
	}
	if sibling != "" && (!filepath.IsAbs(sibling) || sibling == first || sibling == second) {
		t.Fatal("optional DM-03 sibling requires a third independent installed Client profile")
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(stockInstalledRelayAlias, "0"))
	if err != nil {
		t.Fatalf("disposable public-address alias is unavailable: %v", err)
	}
	maximumDuration := 6 * time.Minute
	if sibling != "" {
		maximumDuration = 9 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), maximumDuration)
	defer cancel()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.advance = 0
	gate, community := fixture.gate, fixture.runtime
	// This two-client installed run opens several short-lived mailbox sessions.
	// Use the ordinary owner budget and a running clock; the enrollment unit
	// fixture's two active slots and frozen clock would retain every session.
	gate.runtime.limits = relaySessionLimits{MaxPending: 16, MaxActive: 64,
		ChallengeTTL: 10 * time.Second, SessionTTL: 30 * time.Second}
	gate.runtime.clock = time.Now
	gate.clock = time.Now
	community.store.now = time.Now
	const ordinaryScopes = relayRequestSubmit | relayRequestReceive | relayDirectSend | relayDirectReceive
	gate.runtime.authorizeSelected = relayLedgerSessionAuthority(ordinaryScopes)
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2})
	gate.operatorAccess = &policy
	gate.invitePolicy = &relayInvitationPolicy{maxStored: 4, maxOutstandingPerIssuer: 2, maxLifetime: time.Hour,
		maxRosterWindow: time.Hour, rates: relayRequestRateLimits{authTotal: 100, authIP: 100, contactTotal: 60, newProfile: 30, newDevice: 30}}
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		if err := relaypolicy.EnsureRelayOperatorSchema(ctx, tx); err != nil {
			return err
		}
		binding, err := community.store.relayOperatorBinding(ctx, tx, fixture.scope, fixture.member.DeviceID)
		if err != nil {
			return err
		}
		_, _, err = relaypolicy.SetRelayOperatorScopes(ctx, tx, binding, 0, relayInvitationScopes)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	limits := relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 64 << 10, MaxReservedBytes: 1 << 20,
		MaxReservations: 32, MaxRetainedReservations: 64}
	attachmentLease, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	attachments, err := newRelayAttachmentMailbox(gate, attachmentLease, authorizeStoredRelayDirectRoute,
		relaypolicy.AttachmentLimits{MaxAttachmentBytes: 2 << 20, MaxReservedBytes: 8 << 20,
			MaxReservations: 8, MaxRetainedReservations: 16, MaxSenderReservedBytes: 8 << 20,
			MaxSenderReservations: 8, MaxSenderRetained: 16, MaxTTL: 12 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// The installed QA Client may stage an exact packet for ten minutes. The
	// disposable Relay must accept that deadline, while short-TTL rejection is
	// exercised by the ordinary mailbox tests.
	mailbox := relayDeviceMailbox{gate: gate, maxTTL: 12 * time.Minute, limits: limits,
		authorize: authorizeStoredRelayDirectRoute, ownRosterRead: true, attachments: attachments,
		rosterPublisher: &relayRosterPublisher{gate: gate, policy: relayRosterPublicationPolicy{maxWindow: time.Hour, maxStoredProfiles: 4}},
		signalPreKeys:   &relaySignalPreKeyPolicy{maxTotal: 64, maxPerDevice: 16},
		friendRequests: &relayFriendRequestPolicy{limits: limits, maxTTL: 2 * time.Minute, resolutions: true,
			issuance: &relaypolicy.FriendCodeLimits{MaxStoredCodes: 8, MaxUsesPerCode: 1, MaxLifetime: 10 * time.Minute}},
		directConsent: &relayDirectConsentHTTPPolicy{maxOffers: 8, signalIdentity: true, fileGalleryCapability: true,
			filePreviewCapability: true,
			limits: relayDirectConsentLimits{
				// This installed E2E tests the initial route and encrypted file handoff,
				// not lease renewal. Keep this isolated fixture's explicit consent
				// valid across native Windows setup and the full installed handoff;
				// production consent policy is exercised by its own tests.
				maxPairs: 8, challengeTTL: 15 * time.Second, maxLease: 15 * time.Minute, policy: strings.Repeat("a", 64)}},
	}
	prepareStockInstalledRelayBroker(t, ctx, &mailbox)
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := ensureRelayFileGalleryCapabilitySchema(ctx, tx, fixture.scope); err != nil {
			return err
		}
		return ensureRelayFilePreviewCapabilitySchema(ctx, tx, fixture.scope)
	}); err != nil {
		t.Fatal(err)
	}
	if !mailbox.fileGalleryCapabilityHTTPEnabled() || !mailbox.filePreviewCapabilityHTTPEnabled() || !mailbox.attachmentStorageReady() {
		t.Fatal("installed QA Relay lacks its required encrypted attachment gallery and addressed preview")
	}
	var originalFetches atomic.Int64
	var previewPublishAttempts atomic.Int64
	mailboxHTTP := newRelayMailboxHTTPHandler(mailbox, 8).(*relayMailboxHTTPHandler)
	if mailboxHTTP.storageClass != "persistent" {
		t.Fatalf("installed QA Relay did not authenticate persistent mailbox storage: %q", mailboxHTTP.storageClass)
	}
	protected := protectedStandaloneHTTPHandler(community, config{}, nil, mailboxHTTP)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Test-only observation of the exact mailbox request. Keep the bounded
		// body intact for the real handler and leave streaming uploads untouched.
		if r.URL.Path == relayMailboxHTTPPath && r.ContentLength > 0 && r.ContentLength <= relayMailboxRequestLimit {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "fixture read failed", http.StatusInternalServerError)
				return
			}
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
			var request struct {
				Op string `json:"op"`
			}
			if json.Unmarshal(body, &request) == nil {
				switch request.Op {
				case "fetchAttachment":
					originalFetches.Add(1)
				case "publishFilePreviewCapability":
					previewPublishAttempts.Add(1)
				}
			}
		}
		protected.ServeHTTP(w, r)
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	certificate := stockInstalledRelayCertificate(t)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true}
	server.StartTLS()
	defer server.Close()
	// The two installed windows cannot both hold foreground access. Let the
	// sender finish each protected outbox handoff before focusing the receiver.
	// This local QA probe reports only whether the Relay durably published the
	// request or resolution; it is not part of the production Relay handler.
	publicationProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var table string
		switch r.URL.Path {
		case "/request":
			table = "relay_friend_request_publications"
		case "/resolution":
			table = "relay_friend_resolutions"
		case "/original-count":
			_, _ = w.Write([]byte(strconv.FormatInt(originalFetches.Load(), 10)))
			return
		case "/preview-count":
			device := r.URL.Query().Get("device")
			if len(device) != 64 {
				http.Error(w, "invalid device", http.StatusBadRequest)
				return
			}
			if _, err := hex.DecodeString(device); err != nil {
				http.Error(w, "invalid device", http.StatusBadRequest)
				return
			}
			var count int
			err := community.store.db.QueryRowContext(r.Context(),
				`SELECT COUNT(*) FROM main.relay_file_preview_capabilities
				 WHERE relay_id=? AND generation_id=? AND device_id=? AND json_extract(proof,'$.supported')=1`,
				fixture.scope.RelayID, fixture.scope.GenerationID, device).Scan(&count)
			if err != nil {
				http.Error(w, "preview check unavailable: "+err.Error(), http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(strconv.Itoa(count)))
			return
		case "/ack-count":
			sender := r.URL.Query().Get("sender")
			if len(sender) != 64 {
				http.Error(w, "invalid sender", http.StatusBadRequest)
				return
			}
			if _, err := hex.DecodeString(sender); err != nil {
				http.Error(w, "invalid sender", http.StatusBadRequest)
				return
			}
			var count int
			err := community.store.db.QueryRowContext(r.Context(),
				"SELECT COUNT(*) FROM main.relay_device_mailbox_ack WHERE relay_id=? AND generation_id=? AND sender_id=?",
				fixture.scope.RelayID, fixture.scope.GenerationID, sender).Scan(&count)
			if err != nil {
				http.Error(w, "acknowledgement check unavailable", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(strconv.Itoa(count)))
			return
		default:
			http.NotFound(w, r)
			return
		}
		var count int
		err := community.store.db.QueryRowContext(r.Context(),
			"SELECT COUNT(*) FROM main."+table+" WHERE relay_id=? AND generation_id=? AND broker_sequence>0",
			fixture.scope.RelayID, fixture.scope.GenerationID).Scan(&count)
		if err != nil {
			http.Error(w, "publication check unavailable", http.StatusServiceUnavailable)
			return
		}
		if count > 0 {
			_, _ = w.Write([]byte("published"))
		} else {
			_, _ = w.Write([]byte("pending"))
		}
	}))
	defer publicationProbe.Close()
	origin := "https://" + net.JoinHostPort(stockInstalledRelayName, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	pin := sha256.Sum256(certificate.Certificate[0])
	inputFields := map[string]any{
		"origin": origin, "certPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		"fingerprint": hex.EncodeToString(pin[:]), "serverId": community.serverID, "cutoverDigest": community.cutoverDigest,
		"relayId": fixture.scope.RelayID, "generationId": fixture.scope.GenerationID,
		"publicationProbe": publicationProbe.URL,
		"credentials": map[string]string{"root": hex.EncodeToString(fixture.communityKey.root.Seed()),
			"device": hex.EncodeToString(fixture.communityKey.device.Seed())},
		"installed": installed, "profiles": []string{first, second},
	}
	if sibling != "" {
		inputFields["dm03SiblingProfile"] = sibling
	}
	input, err := json.Marshal(inputFields)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "client", "windows", "scripts", "verify-friends-stock-relay-e2e.mjs")
	command := exec.CommandContext(ctx, "node", script)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("FRIENDS_STOCK_INSTALLED_RELAY_E2E_PASS")) {
		gate.runtime.mu.Lock()
		active, pending := len(gate.runtime.active), len(gate.runtime.pending)
		gate.runtime.mu.Unlock()
		t.Fatalf("installed stock Friends Relay E2E failed: %v (active sessions %d/%d, pending %d/%d, preview publish attempts %d)\n%s",
			err, active, gate.runtime.limits.MaxActive, pending, gate.runtime.limits.MaxPending, previewPublishAttempts.Load(), output)
	}
	if previewPublishAttempts.Load() == 0 {
		t.Fatal("installed stock Friends Relay never received a signed preview capability publication")
	}
	t.Log(strings.TrimSpace(string(output)))
}
