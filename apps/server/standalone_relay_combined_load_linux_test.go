//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// This opt-in qualification keeps the protected Community writer, Relay gate,
// persistent broker and TLS listener in one Server. The LiveKit upstream is a
// synthetic route target; the test does not claim media transport acceptance.
func TestProtectedRelayCombinedPinnedLoad(t *testing.T) {
	if os.Getenv("PAWTALK_RELAY_COMBINED_LOAD") != "1" {
		t.Skip("set PAWTALK_RELAY_COMBINED_LOAD=1 for bounded combined load qualification")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	fixture.advance = 0
	gate, store, scope, now := fixture.gate, fixture.runtime.store, fixture.scope, fixture.clock
	sender, recipient := newTestMemberSigner(71), newTestMemberSigner(72)
	senderProof := signTestRelayRoster(t, sender.root, sender.device, verifiedRelayRoster{}, now)
	recipientProof := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, now)
	senderRoster, recipientRoster := verifiedTestRelayRoster(t, senderProof), verifiedTestRelayRoster(t, recipientProof)
	permission := relayDirectRoutePermission{SenderID: senderRoster.profileID, SenderDeviceID: senderProof.Approval.WriterDevice,
		SenderGrantID: "combined-sender", RecipientID: recipientRoster.profileID,
		RecipientDeviceID: recipientProof.Approval.WriterDevice, RecipientGrantID: "combined-recipient",
		Revision: 1, ExpiresAtMS: now.Add(2 * time.Minute).UnixMilli()}
	const envelopeBytes = 32 << 10
	const reserved = 4
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	var err error
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	budget.MaxRecords = reserved
	budget.MaxBytes = reserved * (envelopeBytes + relayBrokerMinPayloadCharge)
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	if _, err := gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, entry := range []struct {
			profile, grant string
			proof          relayRosterProof
		}{
			{permission.SenderID, permission.SenderGrantID, senderProof},
			{permission.RecipientID, permission.RecipientGrantID, recipientProof},
		} {
			if err := relaypolicy.IssueGrant(ctx, tx, now, policy, relaypolicy.GrantRequest{
				ID: entry.grant, ProfileID: entry.profile, Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				return err
			}
			decision, err := observeRelayRoster(ctx, tx, scope, entry.profile, now, 15*time.Minute, 4, entry.proof,
				func(context.Context, membershipIdentityQuery, relaypolicy.FriendCodeScope, string, time.Time) error {
					return nil
				})
			if err != nil {
				return err
			}
			if decision != relayRosterAccepted {
				return errRelayRosterDenied
			}
		}
		if err := storeRelayDirectRoute(ctx, tx, scope, now, 0, permission); err != nil {
			return err
		}
		return relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, budget)
	}); err != nil {
		t.Fatal(err)
	}
	gate.runtime.stop()
	sessions, err := newManagedRelaySessionRuntime(store, gate.runtime.hostBinding(gate.project),
		relaySessionLimits{MaxPending: 500, MaxActive: 500, ChallengeTTL: time.Minute, SessionTTL: 2 * time.Minute},
		func() time.Time { return fixture.clock },
		relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery, sessionScope relaypolicy.FriendCodeScope,
			claim relaySessionClaim, _ relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
			window := relayRosterSessionWindow{Scope: sessionScope, Head: claim.RosterHead, ExpiresMS: at.Add(time.Minute).UnixMilli()}
			switch claim.ProfileID {
			case permission.SenderID:
				window.GrantID, window.Allowed = permission.SenderGrantID, relayDirectSend
			case permission.RecipientID:
				window.GrantID, window.Allowed = permission.RecipientGrantID, relayDirectReceive
			default:
				return relayRosterSessionWindow{}, errRelayRosterDenied
			}
			return window, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	gate.runtime = sessions
	broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), scope, budget, envelopeBytes, true)
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceFunc(func() { broker.Close(); sessions.stop() })
	defer release()
	if !embeddedRelayBrokerLocal(broker.server) || broker.mailboxStorageClass != "persistent" {
		t.Fatal("broker is not file-backed and private")
	}
	mailbox := relayDeviceMailbox{gate: gate, broker: broker, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: envelopeBytes,
			MaxReservedBytes: reserved * envelopeBytes, MaxReservations: reserved,
			MaxRetainedReservations: reserved, DeviceBrokerBudget: &budget}}
	media := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		respond(w, http.StatusOK, map[string]string{"media": "reachable"})
	}))
	defer media.Close()
	target, err := url.Parse(media.URL)
	if err != nil {
		t.Fatal(err)
	}
	community := fixture.runtime.handlerWithVoice(config{}, target)
	relay := newRelayMailboxHTTPHandler(mailbox, 16).(*relayMailboxHTTPHandler)
	if !standaloneRelaySharesWriter(store, relay) {
		t.Fatal("Relay does not share Community writer")
	}
	lifecycle := newRelayLifecycleHTTP(community)
	if !lifecycle.installPrepared(protectedStandaloneHTTPHandlerWithCommunity(fixture.runtime, community, relay), release) {
		t.Fatal("combined protected router did not install")
	}
	dial := startRelayAttachmentHTTPTestServer(t, lifecycle)
	peers := make([]*relayAttachmentHTTPTestPeer, 0, 500)
	defer func() {
		for _, peer := range peers {
			_ = peer.connection.Close()
		}
	}()
	lookup := &managedAttachmentTestFixture{relaySessionTestFixture: &relaySessionTestFixture{store: store, scope: scope}}
	var checkCommunity func()
	checkCommunity = func() {
		t.Helper()
		certificate := peers[0].connection.ConnectionState().PeerCertificates[0]
		pin := sha256.Sum256(certificate.Raw)
		client := selfhostPinnedClient(certificate, hex.EncodeToString(pin[:]))
		defer client.CloseIdleConnections()
		base := strings.TrimSuffix(peers[0].endpoint, relayMailboxHTTPPath)
		var state struct {
			Community struct {
				Name string `json:"name"`
			} `json:"community"`
		}
		selfhostFixtureRequest(t, client, base, http.MethodGet, "/api/v3/state", fixture.member.Token, nil, http.StatusOK, &state)
		if state.Community.Name == "" {
			t.Fatal("Community state lost during Relay load")
		}
		var voice struct {
			ChannelID string `json:"channelId"`
		}
		selfhostFixtureRequest(t, client, base, http.MethodGet, "/api/v3/voice/move", fixture.member.Token, nil, http.StatusOK, &voice)
		selfhostFixtureRequest(t, client, base, http.MethodGet, "/api/v3/voice/move", "", nil, http.StatusUnauthorized, nil)
		var signal struct {
			Media string `json:"media"`
		}
		selfhostFixtureRequest(t, client, base, http.MethodGet, "/rtc/", "", nil, http.StatusOK, &signal)
		if signal.Media != "reachable" {
			t.Fatal("synthetic voice upstream was unreachable")
		}
	}
	start := time.Now()
	var firstCPU syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &firstCPU); err != nil {
		t.Fatal(err)
	}
	latencies := make([]time.Duration, 0, 500)
	var senderPeer, recipientPeer *relayAttachmentHTTPTestPeer
	for i := 0; i < 500; i++ {
		attempt := time.Now()
		peer := dial(ctx)
		if i == 0 {
			signInRelayAttachmentHTTPTestPeer(t, ctx, peer, lookup, permission.RecipientID,
				permission.RecipientDeviceID, relayDirectReceive, recipient.device, "")
			recipientPeer = peer
		} else {
			signInRelayAttachmentHTTPTestPeer(t, ctx, peer, lookup, permission.SenderID,
				permission.SenderDeviceID, relayDirectSend, sender.device, "")
			if senderPeer == nil {
				senderPeer = peer
			}
		}
		peers = append(peers, peer)
		latencies = append(latencies, time.Since(attempt))
		count := len(peers)
		if count != 25 && count != 100 && count != 500 {
			continue
		}
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		var usage syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			t.Fatal(err)
		}
		cpu := time.Duration(usage.Utime.Sec-firstCPU.Utime.Sec+usage.Stime.Sec-firstCPU.Stime.Sec)*time.Second +
			time.Duration(usage.Utime.Usec-firstCPU.Utime.Usec+usage.Stime.Usec-firstCPU.Stime.Usec)*time.Microsecond
		ordered := slices.Clone(latencies)
		slices.Sort(ordered)
		t.Logf("combined sessions=%d elapsed=%s cpu=%s handshake_auth_p95=%s heap=%d peak_rss_kib=%d",
			count, time.Since(start), cpu, ordered[(count*95-1)/100], memory.Alloc, usage.Maxrss)
		if memory.Alloc > 256<<20 || usage.Maxrss > 512<<10 {
			t.Fatalf("resource guard at %d sessions", count)
		}
		checkCommunity()
		if count == 25 {
			payload := bytes.Repeat([]byte{0x9f, 0x37, 0x50, 0x0a}, envelopeBytes/4)
			for slot := 0; slot <= reserved; slot++ {
				want := http.StatusOK
				if slot == reserved {
					want = http.StatusForbidden
				}
				readRelayAttachmentHTTPTestResponse(t, senderPeer.post(t, ctx, map[string]any{"op": "submit",
					"recipientId": permission.RecipientID, "recipientDeviceId": permission.RecipientDeviceID,
					"envelopeId": fmt.Sprintf("%064x", slot+1), "expiresAtMs": now.Add(30 * time.Second).UnixMilli(),
					"ciphertext": base64.StdEncoding.EncodeToString(payload)}), want, nil)
			}
		}
	}
	if len(gate.runtime.active) != 500 {
		t.Fatal("authenticated sessions lost during overlap")
	}
	fetchedAt := time.Now()
	response := recipientPeer.post(t, ctx, map[string]any{"op": "fetch",
		"senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID,
		"envelopeId": fmt.Sprintf("%064x", 1)})
	defer response.Body.Close()
	encoded, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	var fetched relayMailboxCiphertextReply
	if err != nil || len(encoded) >= 64<<10 || response.StatusCode != http.StatusOK || json.Unmarshal(encoded, &fetched) != nil {
		t.Fatalf("bounded fetch status=%d bytes=%d error=%v", response.StatusCode, len(encoded), err)
	}
	if len(fetched.Ciphertext) != envelopeBytes || fetched.ExpiresAtMS != now.Add(30*time.Second).UnixMilli() ||
		sha256.Sum256(fetched.Ciphertext) != sha256.Sum256(bytes.Repeat([]byte{0x9f, 0x37, 0x50, 0x0a}, envelopeBytes/4)) {
		t.Fatal("persistent queue payload changed during session load")
	}
	t.Logf("combined fetch_under_500_sessions=%s packet_bytes=%d", time.Since(fetchedAt), envelopeBytes)
	checkCommunity()
	extra := dial(ctx)
	defer extra.connection.Close()
	var begin struct {
		Challenge relayDeviceChallenge `json:"challenge"`
	}
	readRelayAttachmentHTTPTestResponse(t, extra.post(t, ctx, map[string]any{"op": "begin",
		"profileId": permission.SenderID, "deviceId": permission.SenderDeviceID,
		"rosterHead": senderRoster.head, "scopes": relayDirectSend}), http.StatusOK, &begin)
	binding, err := relayConnectionBinding(extra.connection)
	if err != nil {
		t.Fatal(err)
	}
	challenge := begin.Challenge
	proof := signRelaySessionTestChallenge(t, relaySessionChallenge{Scope: scope, RuntimeID: challenge.RuntimeID,
		Claim: relaySessionClaim{ProfileID: permission.SenderID, DeviceID: permission.SenderDeviceID,
			RosterHead: senderRoster.head, Scopes: relayDirectSend}, Nonce: challenge.Nonce,
		IssuedMS: challenge.IssuedMS, ExpiresMS: challenge.ExpiresMS, binding: binding}, sender.device)
	readRelayAttachmentHTTPTestResponse(t, extra.post(t, ctx, map[string]any{"op": "finish",
		"nonce": challenge.Nonce, "signature": proof}), http.StatusForbidden, nil)
	if len(gate.runtime.active) != 500 {
		t.Fatal("overflow changed active session count")
	}
	if info, err := broker.stream.Info(ctx); err != nil || info.State.Msgs != reserved {
		t.Fatalf("persistent broker record count: info=%+v err=%v", info, err)
	}
	if err := lifecycle.drain(ctx); err != nil {
		t.Fatal(err)
	}
	checkCommunity()
	certificate := peers[0].connection.ConnectionState().PeerCertificates[0]
	pin := sha256.Sum256(certificate.Raw)
	client := selfhostPinnedClient(certificate, hex.EncodeToString(pin[:]))
	defer client.CloseIdleConnections()
	selfhostFixtureRequest(t, client, strings.TrimSuffix(peers[0].endpoint, relayMailboxHTTPPath),
		http.MethodGet, relayMailboxHTTPPath, "", nil, http.StatusNotFound, nil)
	for _, peer := range peers {
		_ = peer.connection.Close()
		gate.runtime.discardCredential(peer.credential)
	}
	if len(gate.runtime.active) != 0 {
		t.Fatal("drain retained credentials")
	}
}
