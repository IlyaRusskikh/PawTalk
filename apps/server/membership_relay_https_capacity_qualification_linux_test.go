//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

// Opt-in local qualification, not an operator preset or installed Server test.
// Run in a memory-limited, network-disabled container; every connection is
// loopback TLS 1.3 and verifies the fixture certificate before authentication.
func TestRelayCandidatePinnedHTTPSAndBrokerLoad(t *testing.T) {
	if os.Getenv("PAWTALK_RELAY_EAR09_HTTPS_LOAD") != "1" {
		t.Skip("set PAWTALK_RELAY_EAR09_HTTPS_LOAD=1 for bounded local load qualification")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	fixture, mailbox, _, request, _ := testRelayAggregateCheckpoint(t)
	fixture.gate.runtime.discardCredential(fixture.senderToken)
	fixture.gate.runtime.discardCredential(fixture.readerToken)
	fixture.gate.runtime.limits.MaxActive = 500
	fixture.gate.runtime.limits.MaxPending = 500
	mailbox.attachments = nil
	const envelopeBytes = 32 << 10
	const reserved = 4
	mailbox.limits = relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: envelopeBytes,
		MaxReservedBytes: reserved * envelopeBytes, MaxReservations: reserved, MaxRetainedReservations: reserved}
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	var err error
	budget.StreamID, err = relaypolicy.DeviceMailboxBrokerStreamID(fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	budget.MaxRecords = reserved
	budget.MaxBytes = reserved * (envelopeBytes + relayBrokerMinPayloadCharge)
	broker, err := openEmbeddedRelayBroker(ctx, t.TempDir(), fixture.scope, budget, envelopeBytes, true)
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	mailbox.broker, mailbox.limits.DeviceBrokerBudget = broker, &budget
	provisionTestEmbeddedRelayBudget(t, ctx, fixture, &request, budget)
	if !embeddedRelayBrokerLocal(broker.server) || broker.mailboxStorageClass != "persistent" {
		t.Fatal("qualification broker opened a listener or a volatile stream")
	}

	dial := startRelayAttachmentHTTPTestServer(t, newRelayMailboxHTTPHandler(mailbox, 16))
	peers := make([]*relayAttachmentHTTPTestPeer, 0, 500)
	defer func() {
		for _, peer := range peers {
			_ = peer.connection.Close()
		}
	}()
	permission := fixture.permission
	senderKey, recipientKey := newTestMemberSigner(71).device, newTestMemberSigner(72).device
	const maxRSSKiB = 512 << 10
	const maxHeapBytes = 256 << 20
	start := time.Now()
	var firstCPU syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &firstCPU); err != nil {
		t.Fatal(err)
	}
	var recipient, sender *relayAttachmentHTTPTestPeer
	latencies := make([]time.Duration, 0, 500)
	for i := 0; i < 500; i++ {
		attempt := time.Now()
		peer := dial(ctx)
		if i == 0 {
			signInRelayAttachmentHTTPTestPeer(t, ctx, peer, fixture, permission.RecipientID,
				permission.RecipientDeviceID, relayDirectReceive, recipientKey, "")
			recipient = peer
		} else {
			signInRelayAttachmentHTTPTestPeer(t, ctx, peer, fixture, permission.SenderID,
				permission.SenderDeviceID, relayDirectSend, senderKey, "")
			if sender == nil {
				sender = peer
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
		cpu := time.Duration(usage.Utime.Sec-firstCPU.Utime.Sec)*time.Second +
			time.Duration(usage.Utime.Usec-firstCPU.Utime.Usec)*time.Microsecond +
			time.Duration(usage.Stime.Sec-firstCPU.Stime.Sec)*time.Second +
			time.Duration(usage.Stime.Usec-firstCPU.Stime.Usec)*time.Microsecond
		ordered := slices.Clone(latencies)
		slices.Sort(ordered)
		t.Logf("authenticated pinned TLS connections=%d elapsed=%s process_cpu=%s handshake_auth_p95=%s heap_alloc=%d peak_rss_kib=%d",
			count, time.Since(start), cpu, ordered[(count*95-1)/100], memory.Alloc, usage.Maxrss)
		if memory.Alloc > maxHeapBytes || usage.Maxrss > maxRSSKiB {
			t.Fatalf("bounded load guard reached after %d connections: heap=%d peak_rss_kib=%d",
				count, memory.Alloc, usage.Maxrss)
		}
		if count == 25 {
			payload := bytes.Repeat([]byte{0x9f, 0x37, 0x50, 0x0a}, envelopeBytes/4)
			var submitTimes []time.Duration
			for slot := 0; slot < reserved+1; slot++ {
				submittedAt := time.Now()
				response := sender.post(t, ctx, map[string]any{"op": "submit",
					"recipientId": permission.RecipientID, "recipientDeviceId": permission.RecipientDeviceID,
					"envelopeId":  fmt.Sprintf("%064x", slot+1),
					"expiresAtMs": fixture.now.Add(30 * time.Second).UnixMilli(),
					"ciphertext":  base64.StdEncoding.EncodeToString(payload)})
				want := http.StatusOK
				if slot == reserved {
					want = http.StatusForbidden
				}
				readRelayAttachmentHTTPTestResponse(t, response, want, nil)
				submitTimes = append(submitTimes, time.Since(submittedAt))
			}
			t.Logf("persistent broker accepted=%d packet_bytes=%d submit_elapsed=%v", reserved, envelopeBytes, submitTimes)
			if info, err := broker.stream.Info(ctx); err != nil || info.State.Msgs != reserved ||
				info.Config.MaxMsgs != reserved || info.Config.MaxBytes != budget.MaxBytes {
				t.Fatalf("broker admission differs from pinned budget: info=%+v err=%v", info, err)
			}
		}
	}
	if len(fixture.gate.runtime.active) != 500 || len(peers) != 500 {
		t.Fatal("candidate load did not keep 500 authenticated TLS sessions")
	}
	var fetched relayMailboxCiphertextReply
	fetchedAt := time.Now()
	response := recipient.post(t, ctx, map[string]any{"op": "fetch",
		"senderId": permission.SenderID, "senderDeviceId": permission.SenderDeviceID,
		"envelopeId": fmt.Sprintf("%064x", 1)})
	defer response.Body.Close()
	encoded, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil || len(encoded) >= 64<<10 || response.StatusCode != http.StatusOK ||
		json.Unmarshal(encoded, &fetched) != nil {
		t.Fatalf("bounded fetch response: status=%d bytes=%d error=%v", response.StatusCode, len(encoded), err)
	}
	if len(fetched.Ciphertext) != envelopeBytes || fetched.ExpiresAtMS != fixture.now.Add(30*time.Second).UnixMilli() ||
		sha256.Sum256(fetched.Ciphertext) != sha256.Sum256(bytes.Repeat([]byte{0x9f, 0x37, 0x50, 0x0a}, envelopeBytes/4)) {
		t.Fatal("queue payload changed while candidate TLS sessions remained active")
	}
	t.Logf("persistent broker fetch_under_500_sessions=%s packet_bytes=%d", time.Since(fetchedAt), envelopeBytes)
	for _, peer := range peers {
		_ = peer.connection.Close()
		fixture.gate.runtime.discardCredential(peer.credential)
	}
	if len(fixture.gate.runtime.active) != 0 {
		t.Fatal("candidate load retained credentials after connections closed")
	}
	// The transport was local and pinned. This test deliberately does not assert
	// Community continuity: this fixture has no running Community/LiveKit router.
}
