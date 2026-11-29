//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

type relayAttachmentTestReader func([]byte) (int, error)

func (read relayAttachmentTestReader) Read(p []byte) (int, error) { return read(p) }

type relayAttachmentTestLease interface {
	relayAttachmentStore
	close() error
}

func TestManagedRelayAttachmentKeepsChargeUntilVerifiedPublishOrCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture := newRelayRosterTestFixture(t)
	authority := relayAuthorityDatabase{db: fixture.store.db, scope: fixture.scope, maxRows: 32}
	genesis := testRelayAuthorityGenesis(t, fixture, authority)
	sender, recipient := newTestMemberSigner(71), newTestMemberSigner(72)
	senderProof := signTestRelayRoster(t, sender.root, sender.device, verifiedRelayRoster{}, fixture.now)
	recipientProof := signTestRelayRoster(t, recipient.root, recipient.device, verifiedRelayRoster{}, fixture.now)
	senderRoster := verifiedTestRelayRoster(t, senderProof)
	recipientRoster := verifiedTestRelayRoster(t, recipientProof)
	permission := relayDirectRoutePermission{
		SenderID: senderRoster.profileID, SenderDeviceID: senderProof.Approval.WriterDevice, SenderGrantID: "route-sender",
		RecipientID: recipientRoster.profileID, RecipientDeviceID: recipientProof.Approval.WriterDevice, RecipientGrantID: "route-recipient",
		Revision: 1, ExpiresAtMS: fixture.now.Add(2 * time.Minute).UnixMilli(),
	}
	mutation := func(ctx context.Context, tx *sql.Tx) error {
		policy := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
		for _, entry := range []struct {
			profile, grant string
			proof          relayRosterProof
		}{{permission.SenderID, permission.SenderGrantID, senderProof}, {permission.RecipientID, permission.RecipientGrantID, recipientProof}} {
			if err := relaypolicy.IssueGrant(ctx, tx, fixture.now, policy, relaypolicy.GrantRequest{
				ID: entry.grant, ProfileID: entry.profile, Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Hour),
			}); err != nil {
				return err
			}
			decision, err := observeRelayRoster(ctx, tx, fixture.scope, entry.profile, fixture.now, 15*time.Minute, 4, entry.proof,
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
		return storeRelayDirectRoute(ctx, tx, fixture.scope, fixture.now, 0, permission)
	}
	head, err := authority.plan(ctx, genesis, strings.Repeat("b", 64), mutation)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.commitPrepared(ctx, genesis, head, mutation); err != nil {
		t.Fatal(err)
	}
	fixture.claim = relaySessionClaim{ProfileID: permission.SenderID, DeviceID: permission.SenderDeviceID,
		RosterHead: senderRoster.head, Scopes: relayDirectSend}
	runtime := fixture.runtime(t, relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery,
		scope relaypolicy.FriendCodeScope, claim relaySessionClaim, _ relayRequestScope, now time.Time) (relayRosterSessionWindow, error) {
		return relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, ExpiresMS: now.Add(time.Minute).UnixMilli(),
			GrantID: permission.SenderGrantID, Allowed: relayDirectSend}, nil
	}))
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	proof := signRelaySessionTestChallenge(t, challenge, sender.device)
	credential := finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, nil)
	_, _, secret, _ := relayHostObservationFixture()
	hostAvailable := true
	gate := &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-012345abcdef", secret: secret,
		clock: func() time.Time { return fixture.now },
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if !hostAvailable {
				return relayHostObservationResponse{}, errRelayHostObservationDenied
			}
			return validRelayHostTestResponse(t, secret, request), nil
		}}
	root := t.TempDir()
	lease, directory := openManagedAttachmentTestLease(t, root, fixture.scope)
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: 64, MaxReservedBytes: 64,
		MaxReservations: 1, MaxRetainedReservations: 4, MaxSenderReservedBytes: 64,
		MaxSenderReservations: 1, MaxSenderRetained: 4, MaxTTL: time.Minute}
	newMailbox := func() *relayAttachmentMailbox {
		t.Helper()
		mailbox, err := newRelayAttachmentMailbox(gate, lease, authorizeStoredRelayDirectRoute, limits)
		if err != nil {
			t.Fatal(err)
		}
		return mailbox
	}
	mailbox := newMailbox()
	payload := []byte("reserved synthetic ciphertext")
	input := relayAttachmentSubmission{RequestID: sha256.Sum256([]byte("attachment operation A")),
		RecipientID: permission.RecipientID, RecipientDeviceID: permission.RecipientDeviceID,
		EnvelopeID: strings.Repeat("b", 64), ExpiresAt: fixture.now.Add(10 * time.Second),
		CiphertextBytes: int64(len(payload)), CiphertextDigest: sha256.Sum256(payload)}
	reserved, err := mailbox.reserve(ctx, fixture.binding, credential, input)
	if err != nil || reserved.State != relaypolicy.AttachmentReserved {
		t.Fatalf("reserve attachment: %+v, %v", reserved, err)
	}
	duplicate, err := mailbox.reserve(ctx, fixture.binding, credential, input)
	if err != nil || duplicate.ID != reserved.ID {
		t.Fatalf("retry did not keep the original object: %+v, %v", duplicate, err)
	}
	wrong := input
	wrong.CiphertextDigest = sha256.Sum256([]byte("not the reserved object"))
	if _, err := mailbox.reserve(ctx, fixture.binding, credential, wrong); !errors.Is(err, relaypolicy.ErrAttachmentConflict) {
		t.Fatalf("mutated retry accepted: %v", err)
	}
	noRead := relayAttachmentTestReader(func([]byte) (int, error) {
		t.Fatal("the operation unexpectedly read the incoming body")
		return 0, io.EOF
	})
	if _, err := mailbox.upload(ctx, sha256.Sum256([]byte("foreign binding")), credential, reserved.ID, noRead); err == nil {
		t.Fatal("upload accepted on a different connection binding")
	}
	if err := mailbox.expire(ctx, reserved.ID); !errors.Is(err, relaypolicy.ErrAttachmentUnavailable) {
		t.Fatalf("live reservation was eligible for cleanup: %v", err)
	}
	start := relaypolicy.AttachmentCleanupCursor{}
	if next, count, err := mailbox.reconcile(ctx, start, 1); err != nil || count != 0 || next != start {
		t.Fatalf("expired scan included a live object: %v, %d, %v", next, count, err)
	}

	// Withdrawal between the short authority checks must leave durable bytes
	// inaccessible through the journal and still charged to the reservation.
	body := bytes.NewReader(payload)
	withdrawHost := relayAttachmentTestReader(func(p []byte) (int, error) {
		hostAvailable = false
		return body.Read(p)
	})
	if _, err := mailbox.upload(ctx, fixture.binding, credential, reserved.ID, withdrawHost); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("upload finalized after the host became unavailable: %v", err)
	}
	name := filepath.Join(directory, hex.EncodeToString(reserved.ID[:]))
	if written, err := os.ReadFile(name); err != nil || !bytes.Equal(written, payload) {
		t.Fatalf("complete bytes missing after the host check failed: %q, %v", written, err)
	}
	load := func() relaypolicy.AttachmentReservation {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		stored, err := relaypolicy.LoadAttachment(ctx, tx, fixture.scope, reserved.ID)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	if stored := load(); stored.State != relaypolicy.AttachmentReserved {
		t.Fatalf("interrupted upload state: %+v", stored)
	}
	hostAvailable = true
	if err := lease.close(); err != nil {
		t.Fatal(err)
	}
	lease, _ = openManagedAttachmentTestLease(t, root, fixture.scope)
	mailbox = newMailbox()
	second := input
	second.RequestID = sha256.Sum256([]byte("attachment operation B"))
	if _, err := mailbox.reserve(ctx, fixture.binding, credential, second); !errors.Is(err, relaypolicy.ErrAttachmentFull) {
		t.Fatalf("unfinished publication released its quota: %v", err)
	}
	published, err := mailbox.upload(ctx, fixture.binding, credential, reserved.ID, noRead)
	if err != nil || published.ID != reserved.ID || published.State != relaypolicy.AttachmentPublished {
		t.Fatalf("exact publication recovery: %+v, %v", published, err)
	}
	fixture.now = input.ExpiresAt.Add(time.Millisecond)
	next, count, err := mailbox.reconcile(ctx, start, 1)
	if err != nil || count != 1 || next.ID != reserved.ID {
		t.Fatalf("expired scan did not reconcile reserved file: %v, %d, %v", next, count, err)
	}
	if end, count, err := mailbox.reconcile(ctx, next, 1); err != nil || count != 0 || end != start {
		t.Fatalf("completed scan did not reset its cursor: %v, %d, %v", end, count, err)
	}
	if err := mailbox.expire(ctx, reserved.ID); err != nil {
		t.Fatalf("cleanup replay: %v", err)
	}
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reconciled object still exists: %v", err)
	}
	if stored := load(); stored.State != relaypolicy.AttachmentReleased {
		t.Fatalf("cleanup failed to release quota: %+v", stored)
	}
	second.ExpiresAt = fixture.now.Add(time.Second)
	fresh, err := mailbox.reserve(ctx, fixture.binding, credential, second)
	if err != nil || fresh.ID == reserved.ID || fresh.State != relaypolicy.AttachmentReserved {
		t.Fatalf("released quota was not available: %+v, %v", fresh, err)
	}
	mailbox.limits.MaxReservations, mailbox.limits.MaxSenderReservations = 2, 2
	third := second
	third.RequestID = sha256.Sum256([]byte("attachment operation C"))
	third.ExpiresAt = second.ExpiresAt.Add(time.Second)
	waiting, err := mailbox.reserve(ctx, fixture.binding, credential, third)
	if err != nil {
		t.Fatal(err)
	}
	freshPath := filepath.Join(directory, hex.EncodeToString(fresh.ID[:]))
	if err := os.WriteFile(freshPath, []byte("torn ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	fixture.now = third.ExpiresAt
	end, count, err := mailbox.reconcile(ctx, start, 3)
	if !errors.Is(err, errRelayAttachmentCiphertext) || count != 1 || end != start {
		t.Fatalf("bad file prevented later cleanup: %v, %d, %v", end, count, err)
	}
	tx := fixture.tx(t)
	broken, err := relaypolicy.LoadAttachment(ctx, tx, fixture.scope, fresh.ID)
	if err != nil || broken.State != relaypolicy.AttachmentDeleting {
		t.Fatalf("failed removal lost its charge: %+v, %v", broken, err)
	}
	settled, err := relaypolicy.LoadAttachment(ctx, tx, fixture.scope, waiting.ID)
	_ = tx.Rollback()
	if err != nil || settled.State != relaypolicy.AttachmentReleased {
		t.Fatalf("later reservation is not released: %+v, %v", settled, err)
	}
	if err := os.WriteFile(freshPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if _, count, err := mailbox.reconcile(ctx, start, 3); err != nil || count != 1 {
		t.Fatalf("next pass did not retry charged removal: %d, %v", count, err)
	}
	if _, err := os.Stat(freshPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retried removal left the file in place: %v", err)
	}
}
