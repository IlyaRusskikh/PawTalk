//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestManagedRelayMaintenanceBatchesActivityWithoutPerTickAuthorityChurn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	fixture.advance = 0
	if err := gate.ensureGrantActivitySchema(ctx); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	profile := strings.Repeat("a", 64)
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.clock,
			testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: "managed-activity", ProfileID: profile,
				Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.clock.Add(24 * time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	gate.recordGrantActivity(profile, "managed-activity",
		relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	stop := startStandaloneRelayMaintenance(ctx, relayDeviceMailbox{gate: gate},
		5*time.Millisecond, 250*time.Millisecond)
	defer stop()
	select {
	case <-time.After(60 * time.Millisecond):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	gate.grantActivity.mu.Lock()
	stillPending := len(gate.grantActivity.pending)
	gate.grantActivity.mu.Unlock()
	if stillPending != 1 {
		t.Fatal("managed Relay flushed accepted activity on the ordinary maintenance tick")
	}
	for {
		gate.grantActivity.mu.Lock()
		pending := len(gate.grantActivity.pending)
		gate.grantActivity.mu.Unlock()
		if pending == 0 {
			break
		}
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("managed Relay did not flush its bounded activity batch")
		}
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		lineage, err := relaypolicy.ReadGrantLineageActivity(ctx, tx, fixture.scope,
			fixture.clock.UnixMilli(), "managed-activity")
		if err != nil || len(lineage) != 1 || lineage[0].LatestMS != fixture.clock.UnixMilli() {
			t.Fatalf("managed activity did not become durable: %+v, %v", lineage, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestStandaloneRelayMaintenanceReleasesExpiredObjectsOnlyWithHostAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	lease, directory := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: 64, MaxReservedBytes: 64,
		MaxReservations: 1, MaxRetainedReservations: 4, MaxSenderReservedBytes: 64,
		MaxSenderReservations: 1, MaxSenderRetained: 4, MaxTTL: time.Minute}
	attachments, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute, limits)
	if err != nil {
		t.Fatal(err)
	}
	broker := &relayDeviceMailboxTestBroker{}
	mailbox := relayDeviceMailbox{gate: fixture.gate, broker: broker, authorize: authorizeStoredRelayDirectRoute,
		maxTTL: time.Minute, limits: relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 128, MaxReservations: 1},
		attachments: attachments}
	to := fixture.permission
	payload := []byte("synthetic encrypted attachment")
	expires := fixture.now.Add(5 * time.Second)
	attachment := relayAttachmentSubmission{RequestID: sha256.Sum256([]byte("scheduled attachment")),
		RecipientID: to.RecipientID, RecipientDeviceID: to.RecipientDeviceID, EnvelopeID: strings.Repeat("a", 64),
		ExpiresAt: expires, CiphertextBytes: int64(len(payload)), CiphertextDigest: sha256.Sum256(payload)}
	record, err := attachments.reserve(ctx, fixture.binding, fixture.senderToken, attachment)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attachments.upload(ctx, fixture.binding, fixture.senderToken, record.ID,
		attachment.CiphertextBytes, attachmentTestBody(bytes.NewReader(payload))); err != nil {
		t.Fatal(err)
	}
	address := relayDeviceSubmission{RecipientID: to.RecipientID, RecipientDeviceID: to.RecipientDeviceID,
		EnvelopeID: attachment.EnvelopeID, ExpiresAt: expires, Ciphertext: []byte("synthetic encrypted message"),
		AttachmentIDs: [][32]byte{record.ID}}
	if _, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, address); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, hex.EncodeToString(record.ID[:]))
	fixture.now = expires.Add(time.Second)
	fixture.hostAvailable = false
	originalObserve := fixture.gate.observe
	secondSweep := make(chan struct{})
	observations := 0
	fixture.gate.observe = func(ctx context.Context, query relayHostObservationRequest) (relayHostObservationResponse, error) {
		observations++
		// Attachments and the message queue both had one live, denied pass.
		if observations == 3 {
			close(secondSweep)
		}
		return originalObserve(ctx, query)
	}
	stop := startStandaloneRelayMaintenance(ctx, mailbox, 5*time.Millisecond)
	select {
	case <-secondSweep:
	case <-ctx.Done():
		stop()
		t.Fatal("maintenance never consulted the host")
	}
	stop()
	if _, err := os.Stat(file); err != nil || broker.deletes != 0 || broker.record == nil {
		t.Fatalf("unavailable host did not freeze maintenance: file error=%v, deletes=%d", err, broker.deletes)
	}

	fixture.hostAvailable = true
	fixture.gate.observe = originalObserve
	stop = startStandaloneRelayMaintenance(ctx, mailbox, 5*time.Millisecond)
	defer stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		var queued int
		if err := fixture.store.db.QueryRowContext(ctx, "SELECT count(*) FROM relay_device_mailbox").Scan(&queued); err != nil {
			t.Fatal(err)
		}
		if queued == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("maintenance did not release the expired broker reservation")
		case <-poll.C:
		}
	}
	stop() // Join before inspecting the broker or releasing the owned file lease.
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) || broker.deletes != 1 || broker.record != nil {
		t.Fatalf("maintenance did not remove exact expired payloads: file error=%v, deletes=%d", err, broker.deletes)
	}
	attachment.RequestID = sha256.Sum256([]byte("next scheduled attachment"))
	attachment.ExpiresAt = fixture.now.Add(5 * time.Second)
	if _, err := attachments.reserve(ctx, fixture.binding, fixture.senderToken, attachment); err != nil {
		t.Fatalf("maintenance did not release attachment quota: %v", err)
	}
}
