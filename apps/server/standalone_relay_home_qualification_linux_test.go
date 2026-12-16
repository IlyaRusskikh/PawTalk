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

// Home candidate integration: fifty current SQLite grants, twenty-five pinned
// TLS Relay sessions, a persistent JetStream queue, and Community requests on
// the same listener before and after Relay drains. This is diagnostic only:
// two profiles own the TLS sessions. The fast mode writes 128 KiB of a
// configured 128 MB queue; the full mode writes 128 MiB and checks reopen.
// Both modes write only 128 KiB of the configured 2 GB attachment ceiling.
// No real LiveKit media or 14-day retention is measured here.
func TestProtectedRelayHomeCandidateIntegratedLoad(t *testing.T) {
	if os.Getenv("PAWTALK_RELAY_HOME_QUALIFICATION") != "1" {
		t.Skip("set PAWTALK_RELAY_HOME_QUALIFICATION=1 for local Home candidate measurement")
	}
	fullQueue := os.Getenv("PAWTALK_RELAY_HOME_FULL_QUEUE") == "1"
	deadline := 120 * time.Second
	if fullQueue {
		deadline = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), deadline)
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
	envelopeBytes, reserved := 32<<10, 4
	if fullQueue {
		envelopeBytes, reserved = 256<<10, 512
	}
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	var err error
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(scope)
	if err != nil {
		t.Fatal(err)
	}
	budget.MaxRecords = int64(reserved)
	// The fast mode keeps this local workload to four 32 KiB records.
	budget.MaxBytes = 128000000
	if fullQueue {
		// JetStream accounts for metadata in addition to the logical 128 MiB.
		budget.MaxBytes = 128<<20 + int64(reserved)*relayBrokerMinPayloadCharge
	}
	policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 50})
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
		// Fill the real SQLite grant ledger with 48 independent profiles.
		// They do not authenticate TLS sessions in this workload.
		for i := 0; i < 48; i++ {
			profile := sha256.Sum256([]byte(fmt.Sprintf("home-profile-%d", i)))
			if err := relaypolicy.IssueGrant(ctx, tx, now, policy, relaypolicy.GrantRequest{
				ID: fmt.Sprintf("home-grant-%d", i), ProfileID: hex.EncodeToString(profile[:]),
				Source: relaypolicy.OperatorGrant, ExpiresAt: now.Add(time.Hour),
			}); err != nil {
				return err
			}
		}
		if err := storeRelayDirectRoute(ctx, tx, scope, now, 0, permission); err != nil {
			return err
		}
		return relaypolicy.ProvisionDeviceMailboxBrokerBudget(ctx, tx, scope, budget)
	}); err != nil {
		t.Fatal(err)
	}
	var currentProfiles int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT profile_id)
		FROM relay_admission_grants WHERE expires_at_ms > ?`, now.UnixMilli()).Scan(&currentProfiles); err != nil || currentProfiles < 50 {
		t.Fatalf("current SQLite profiles=%d, error=%v", currentProfiles, err)
	}
	t.Logf("home current_sqlite_profiles=%d configured_queue_bytes=%d", currentProfiles, budget.MaxBytes)
	gate.runtime.stop()
	sessions, err := newManagedRelaySessionRuntime(store, gate.runtime.hostBinding(gate.project),
		relaySessionLimits{MaxPending: 25, MaxActive: 25, ChallengeTTL: time.Minute, SessionTTL: 2 * time.Minute},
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
	brokerDirectory := t.TempDir()
	broker, err := openEmbeddedRelayBroker(ctx, brokerDirectory, scope, budget, int64(envelopeBytes), true)
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceFunc(func() { broker.Close(); sessions.stop() })
	defer release()
	if !embeddedRelayBrokerLocal(broker.server) || broker.mailboxStorageClass != "persistent" {
		t.Fatal("broker is not file-backed and private")
	}
	mailbox := relayDeviceMailbox{gate: gate, broker: broker, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: 14 * 24 * time.Hour, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: int64(envelopeBytes),
			MaxReservedBytes: int64(reserved * envelopeBytes), MaxReservations: int64(reserved),
			MaxRetainedReservations: int64(reserved), DeviceBrokerBudget: &budget}}
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), scope)
	attachmentLimits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: 2000000000,
		MaxReservedBytes: 2000000000, MaxReservations: 1, MaxRetainedReservations: 1,
		MaxSenderReservedBytes: 2000000000, MaxSenderReservations: 1,
		MaxSenderRetained: 1, MaxTTL: time.Minute}
	mailbox.attachments, err = newRelayAttachmentMailbox(gate, lease,
		authorizeStoredRelayDirectRoute, attachmentLimits)
	if err != nil {
		t.Fatal(err)
	}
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
	peers := make([]*relayAttachmentHTTPTestPeer, 0, 25)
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
	latencies := make([]time.Duration, 0, 25)
	var senderPeer, recipientPeer *relayAttachmentHTTPTestPeer
	for i := 0; i < 25; i++ {
		attempt := time.Now()
		peer := dial(ctx)
		if i == 0 {
			signInRelayAttachmentHTTPTestPeer(t, ctx, peer, lookup, permission.RecipientID,
				permission.RecipientDeviceID, relayDirectReceive, recipient.device, "1")
			recipientPeer = peer
		} else {
			signInRelayAttachmentHTTPTestPeer(t, ctx, peer, lookup, permission.SenderID,
				permission.SenderDeviceID, relayDirectSend, sender.device, "1")
			if senderPeer == nil {
				senderPeer = peer
			}
		}
		peers = append(peers, peer)
		latencies = append(latencies, time.Since(attempt))
		count := len(peers)
		if count != 25 {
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
		t.Logf("home sessions=%d elapsed=%s cpu=%s handshake_auth_p95=%s heap=%d peak_rss_kib=%d",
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
				if fullQueue && slot > 0 && slot%64 == 0 {
					t.Logf("home queue accepted=%d logical_bytes=%d elapsed=%s", slot,
						slot*envelopeBytes, time.Since(start))
				}
			}
		}
	}
	if fullQueue {
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		var usage syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			t.Fatal(err)
		}
		t.Logf("home full_queue_elapsed=%s heap_bytes=%d peak_rss_kib=%d",
			time.Since(start), memory.Alloc, usage.Maxrss)
		if memory.Alloc > 256<<20 || usage.Maxrss > 512<<10 {
			t.Fatal("resource guard after full queue")
		}
	}
	if len(gate.runtime.active) != 25 {
		t.Fatal("authenticated sessions lost during overlap")
	}
	fetchedAt := time.Now()
	response := recipientPeer.post(t, ctx, map[string]any{"op": "fetch",
		"senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID,
		"envelopeId": fmt.Sprintf("%064x", 1)})
	defer response.Body.Close()
	responseLimit := int64(envelopeBytes * 2)
	encoded, err := io.ReadAll(io.LimitReader(response.Body, responseLimit))
	var fetched relayMailboxCiphertextReply
	if err != nil || int64(len(encoded)) >= responseLimit || response.StatusCode != http.StatusOK || json.Unmarshal(encoded, &fetched) != nil {
		t.Fatalf("bounded fetch status=%d bytes=%d error=%v", response.StatusCode, len(encoded), err)
	}
	if len(fetched.Ciphertext) != envelopeBytes || fetched.ExpiresAtMS != now.Add(30*time.Second).UnixMilli() ||
		sha256.Sum256(fetched.Ciphertext) != sha256.Sum256(bytes.Repeat([]byte{0x9f, 0x37, 0x50, 0x0a}, envelopeBytes/4)) {
		t.Fatal("persistent queue payload changed during session load")
	}
	t.Logf("home fetch_under_25_sessions=%s packet_bytes=%d", time.Since(fetchedAt), envelopeBytes)
	// Exercise real attachment reservation and file writes with a small body.
	// The 2 GB configured ceiling is not physically filled by this test.
	attachment := bytes.Repeat([]byte{0x41, 0x7d, 0x55, 0x19}, 32*1024)
	attachmentDigest := sha256.Sum256(attachment)
	var reservation relayAttachmentHTTPReply
	readRelayAttachmentHTTPTestResponse(t, senderPeer.post(t, ctx, map[string]any{
		"op": "reserveAttachment", "requestId": strings.Repeat("6", 64),
		"recipientId": permission.RecipientID, "recipientDeviceId": permission.RecipientDeviceID,
		"envelopeId": strings.Repeat("7", 64), "expiresAtMs": now.Add(30 * time.Second).UnixMilli(),
		"ciphertextBytes": len(attachment), "digest": hex.EncodeToString(attachmentDigest[:]),
	}), http.StatusOK, &reservation)
	startOffset := int64(0)
	var progress relayAttachmentUploadHTTPReply
	readRelayAttachmentHTTPTestResponse(t, senderPeer.requestWithOffset(t, ctx, http.MethodPatch,
		"application/octet-stream", reservation.ObjectID, &startOffset, attachment), http.StatusOK, &progress)
	if progress.Offset != int64(len(attachment)) {
		t.Fatalf("attachment upload offset=%d", progress.Offset)
	}
	readRelayAttachmentHTTPTestResponse(t, senderPeer.post(t, ctx, map[string]any{
		"op": "finishAttachmentUpload", "objectId": reservation.ObjectID,
	}), http.StatusOK, &progress)
	t.Logf("home attachment_written_bytes=%d configured_ceiling=%d", len(attachment), attachmentLimits.MaxAttachmentBytes)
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
		"nonce": challenge.Nonce, "signature": proof}), http.StatusServiceUnavailable, nil)
	if len(gate.runtime.active) != 25 {
		t.Fatal("overflow changed active session count")
	}
	if info, err := broker.stream.Info(ctx); err != nil || info.State.Msgs != uint64(reserved) {
		t.Fatalf("persistent broker record count: info=%+v err=%v", info, err)
	}
	charged := func() int64 {
		t.Helper()
		tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		value, err := relaypolicy.ChargedRelayQueuedBytes(ctx, tx, scope)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	if got, want := charged(), int64(reserved*envelopeBytes); got != want {
		t.Fatalf("SQLite charged queue bytes=%d, want %d", got, want)
	}
	if err := lifecycle.drain(ctx); err != nil {
		t.Fatal(err)
	}
	if fullQueue {
		reopened, err := openEmbeddedRelayBroker(ctx, brokerDirectory, scope, budget, int64(envelopeBytes), false)
		if err != nil {
			t.Fatalf("persistent broker reopen: %v", err)
		}
		defer reopened.Close()
		info, err := reopened.stream.Info(ctx)
		if err != nil || info.State.Msgs != uint64(reserved) || charged() != int64(reserved*envelopeBytes) {
			t.Fatalf("reopened queue and SQLite reservation disagree: info=%+v err=%v", info, err)
		}
		t.Logf("home reopened_file_queue_records=%d physical_bytes=%d sqlite_charged_bytes=%d",
			info.State.Msgs, info.State.Bytes, charged())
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
