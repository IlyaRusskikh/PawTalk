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

func attachmentTestBody(reader io.Reader) func(context.Context, func(io.Reader) error) error {
	return func(_ context.Context, consume func(io.Reader) error) error { return consume(reader) }
}

type relayAttachmentTestLease interface {
	relayAttachmentStore
	close() error
}

type managedAttachmentTestFixture struct {
	*relaySessionTestFixture
	gate                     *relayAuthorityGate
	permission               relayDirectRoutePermission
	senderToken, readerToken string
	readerBinding            [32]byte
	hostAvailable            bool
}

func newManagedAttachmentTestFixture(t *testing.T, ctx context.Context) *managedAttachmentTestFixture {
	t.Helper()
	fixture := newRelayRosterTestFixture(t)
	fixture.limits.ChallengeTTL = 10 * time.Second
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
		window := relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, ExpiresMS: now.Add(time.Minute).UnixMilli()}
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
	challenge := beginRelaySessionTestChallenge(t, runtime, fixture)
	proof := signRelaySessionTestChallenge(t, challenge, sender.device)
	credential := finishRelaySessionTestChallenge(t, runtime, fixture, challenge, proof, fixture.binding, nil)
	reader := *fixture
	reader.binding = sha256.Sum256([]byte("synthetic distinct attachment reader connection"))
	reader.claim = relaySessionClaim{ProfileID: permission.RecipientID, DeviceID: permission.RecipientDeviceID,
		RosterHead: recipientRoster.head, Scopes: relayDirectReceive}
	readerChallenge := beginRelaySessionTestChallenge(t, runtime, &reader)
	readerProof := signRelaySessionTestChallenge(t, readerChallenge, recipient.device)
	readerToken := finishRelaySessionTestChallenge(t, runtime, &reader, readerChallenge, readerProof, reader.binding, nil)
	_, _, secret, _ := relayHostObservationFixture()
	result := &managedAttachmentTestFixture{relaySessionTestFixture: fixture, permission: permission,
		senderToken: credential, readerToken: readerToken, readerBinding: reader.binding, hostAvailable: true}
	result.gate = &relayAuthorityGate{authority: authority, runtime: runtime, project: "pawtalk-012345abcdef", secret: secret,
		clock: func() time.Time { return fixture.now },
		observe: func(_ context.Context, request relayHostObservationRequest) (relayHostObservationResponse, error) {
			if !result.hostAvailable {
				return relayHostObservationResponse{}, errRelayHostObservationDenied
			}
			return validRelayHostTestResponse(t, secret, request), nil
		}}
	return result
}

func TestManagedRelayAttachmentKeepsChargeUntilVerifiedPublishOrCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	permission, credential := fixture.permission, fixture.senderToken
	root := t.TempDir()
	lease, directory := openManagedAttachmentTestLease(t, root, fixture.scope)
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: 64, MaxReservedBytes: 64,
		MaxReservations: 1, MaxRetainedReservations: 4, MaxSenderReservedBytes: 64,
		MaxSenderReservations: 1, MaxSenderRetained: 4, MaxTTL: time.Minute}
	newMailbox := func() *relayAttachmentMailbox {
		t.Helper()
		mailbox, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute, limits)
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
	if _, err := mailbox.upload(ctx, sha256.Sum256([]byte("foreign binding")), credential, reserved.ID, input.CiphertextBytes, attachmentTestBody(noRead)); err == nil {
		t.Fatal("upload accepted on a different connection binding")
	}
	if err := mailbox.expire(ctx, reserved.ID); !errors.Is(err, relaypolicy.ErrAttachmentUnavailable) {
		t.Fatalf("live reservation was eligible for cleanup: %v", err)
	}
	start := relaypolicy.AttachmentCleanupCursor{}
	if next, count, err := mailbox.reconcile(ctx, start, 1, fixture.now); err != nil || count != 0 || next != start {
		t.Fatalf("expired scan included a live object: %v, %d, %v", next, count, err)
	}

	// Withdrawal between the short authority checks must leave durable bytes
	// inaccessible through the journal and still charged to the reservation.
	body := bytes.NewReader(payload)
	withdrawHost := relayAttachmentTestReader(func(p []byte) (int, error) {
		fixture.hostAvailable = false
		return body.Read(p)
	})
	if _, err := mailbox.upload(ctx, fixture.binding, credential, reserved.ID, input.CiphertextBytes, attachmentTestBody(withdrawHost)); !errors.Is(err, errRelayHostObservationDenied) {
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
	fixture.hostAvailable = true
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
	published, err := mailbox.upload(ctx, fixture.binding, credential, reserved.ID, input.CiphertextBytes, attachmentTestBody(noRead))
	if err != nil || published.ID != reserved.ID || published.State != relaypolicy.AttachmentPublished {
		t.Fatalf("exact publication recovery: %+v, %v", published, err)
	}
	fixture.now = input.ExpiresAt.Add(time.Millisecond)
	next, count, err := mailbox.reconcile(ctx, start, 1, fixture.now)
	if err != nil || count != 1 || next.ID != reserved.ID {
		t.Fatalf("expired scan did not reconcile reserved file: %v, %d, %v", next, count, err)
	}
	if end, count, err := mailbox.reconcile(ctx, next, 1, fixture.now); err != nil || count != 0 || end != start {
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
	fixture.now = second.ExpiresAt
	cutoff := fixture.now
	page, count, err := mailbox.reconcile(ctx, start, 1, cutoff)
	if !errors.Is(err, errRelayAttachmentCiphertext) || count != 0 || page.ID != fresh.ID {
		t.Fatalf("bad file did not advance the current sweep: %v, %d, %v", page, count, err)
	}
	fixture.now = third.ExpiresAt
	if end, count, err := mailbox.reconcile(ctx, page, 1, cutoff); err != nil || count != 0 || end != start {
		t.Fatalf("a newly expired reservation extended an existing sweep: %v, %d, %v", end, count, err)
	}
	end, count, err := mailbox.reconcile(ctx, start, 3, fixture.now)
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
	if _, count, err := mailbox.reconcile(ctx, start, 3, fixture.now); err != nil || count != 1 {
		t.Fatalf("next pass did not retry charged removal: %d, %v", count, err)
	}
	if _, err := os.Stat(freshPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retried removal left the file in place: %v", err)
	}
}

func TestManagedRelayAttachmentDownloadsOnlyPublishedMessageReference(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	permission := fixture.permission
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	payload := bytes.Repeat([]byte{0x5a, 0x11, 0xfa}, relayAttachmentDownloadBlock/3+7)
	budget := int64(2 * len(payload))
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: int64(len(payload)), MaxReservedBytes: budget,
		MaxReservations: 2, MaxRetainedReservations: 8, MaxSenderReservedBytes: budget,
		MaxSenderReservations: 2, MaxSenderRetained: 8, MaxTTL: time.Minute}
	attachments, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute, limits)
	if err != nil {
		t.Fatal(err)
	}
	broker := &relayDeviceMailboxTestBroker{}
	mailbox := relayDeviceMailbox{gate: fixture.gate, broker: broker, authorize: authorizeStoredRelayDirectRoute, maxTTL: time.Minute,
		limits:      relaypolicy.FriendRequestQueueLimits{MaxEnvelopeBytes: 128, MaxReservedBytes: 128, MaxReservations: 2},
		attachments: attachments}
	input := relayDeviceSubmission{RecipientID: permission.RecipientID, RecipientDeviceID: permission.RecipientDeviceID,
		EnvelopeID: strings.Repeat("8", 64), ExpiresAt: fixture.now.Add(10 * time.Second), Ciphertext: []byte("synthetic message packet")}
	key := relaypolicy.DeviceEnvelopeKey{SenderID: permission.SenderID, SenderDeviceID: permission.SenderDeviceID, EnvelopeID: input.EnvelopeID}
	reserve := func(marker byte) [32]byte {
		t.Helper()
		record, err := attachments.reserve(ctx, fixture.binding, fixture.senderToken, relayAttachmentSubmission{
			RequestID: [32]byte{marker}, RecipientID: input.RecipientID, RecipientDeviceID: input.RecipientDeviceID,
			EnvelopeID: input.EnvelopeID, ExpiresAt: input.ExpiresAt, CiphertextBytes: int64(len(payload)),
			CiphertextDigest: sha256.Sum256(payload),
		})
		if err != nil {
			t.Fatal(err)
		}
		return record.ID
	}
	upload := func(id [32]byte) {
		t.Helper()
		if _, err := attachments.upload(ctx, fixture.binding, fixture.senderToken, id, int64(len(payload)), attachmentTestBody(bytes.NewReader(payload))); err != nil {
			t.Fatal(err)
		}
	}
	first, unused := reserve(1), reserve(2)
	input.AttachmentIDs = [][32]byte{first}
	if _, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, input); !errors.Is(err, relaypolicy.ErrAttachmentUnavailable) {
		t.Fatalf("unpublished file admission: %v", err)
	}
	if broker.record != nil {
		t.Fatal("rejected attachment set left a packet in the broker")
	}
	for _, object := range [][32]byte{first, unused} {
		upload(object)
	}
	noBytes := func(context.Context, []byte, int64, time.Time) error {
		t.Fatal("unauthorized file reached the receiver")
		return nil
	}
	receive := func(id [32]byte, offset int64, send func(context.Context, []byte, int64, time.Time) error) error {
		return mailbox.downloadAttachment(ctx, fixture.readerBinding, fixture.readerToken, key, id, offset, send)
	}
	if err := receive(first, 0, noBytes); err == nil {
		t.Fatal("published file was offered before the envelope")
	}
	sequence, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, input)
	if err != nil || sequence == 0 {
		t.Fatalf("submit protected reference: %d, %v", sequence, err)
	}
	if err := receive(unused, 0, noBytes); !errors.Is(err, relaypolicy.ErrAttachmentUnavailable) {
		t.Fatalf("unreferenced object from the same address: %v", err)
	}
	if err := mailbox.downloadAttachment(ctx, fixture.binding, fixture.readerToken, key, first, 0, noBytes); err == nil {
		t.Fatal("wrong connection binding accepted")
	}
	replay, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, input)
	if err != nil || replay != sequence {
		t.Fatalf("exact replay: %d, %v", replay, err)
	}
	for _, changed := range [][][32]byte{nil, {unused}, {first, unused}} {
		mutated := input
		mutated.AttachmentIDs = changed
		if _, err := mailbox.submit(ctx, fixture.binding, fixture.senderToken, mutated); !errors.Is(err, relaypolicy.ErrAttachmentConflict) {
			t.Fatalf("changed manifest was accepted: %v", err)
		}
	}

	var got bytes.Buffer
	collect := func(handoff context.Context, block []byte, size int64, deadline time.Time) error {
		if actual, ok := handoff.Deadline(); !ok || !actual.Equal(deadline) || size != int64(len(payload)) {
			t.Fatalf("invalid bounded handoff: %v, %t, %d", actual, ok, size)
		}
		_, err := got.Write(block)
		return err
	}
	if err := receive(first, 0, func(ctx context.Context, block []byte, size int64, deadline time.Time) error {
		fixture.hostAvailable = false
		return collect(ctx, block, size, deadline)
	}); !errors.Is(err, errRelayHostObservationDenied) || got.Len() != relayAttachmentDownloadBlock {
		t.Fatalf("host withdrawal did not fence the next block: bytes=%d, %v", got.Len(), err)
	}
	fixture.hostAvailable = true
	if err := mailbox.acknowledge(ctx, fixture.readerBinding, fixture.readerToken, key, sha256.Sum256(input.Ciphertext)); err != nil {
		t.Fatal(err)
	}
	var sweep relaypolicy.DeviceMailboxCleanupSweep
	if count, err := mailbox.reconcile(ctx, &sweep, 8); err != nil || count != 1 || broker.record != nil {
		t.Fatalf("settled broker packet was not removed: %d, %v", count, err)
	}
	if err := receive(first, int64(got.Len()), collect); err != nil || !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("post-ACK resume: bytes=%d, %v", got.Len(), err)
	}
	if err := receive(first, int64(len(payload)), noBytes); !errors.Is(err, relaypolicy.ErrAttachmentUnavailable) {
		t.Fatalf("resume beyond available bytes: %v", err)
	}
	fixture.now = input.ExpiresAt
	if err := receive(first, 0, noBytes); err == nil {
		t.Fatal("expired message reference remained deliverable")
	}
	if err := attachments.expire(ctx, first); err != nil {
		t.Fatal(err)
	}
	// Finish the previous cursor pass before starting a new expiry scan.
	if count, err := mailbox.reconcile(ctx, &sweep, 8); err != nil || count != 0 {
		t.Fatalf("pre-expiry cursor did not wrap: %d, %v", count, err)
	}
	if count, err := mailbox.reconcile(ctx, &sweep, 8); err != nil || count != 1 {
		t.Fatalf("expired envelope could not be cleaned up: %d, %v", count, err)
	}
	var envelopes, references int
	err = fixture.store.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM main.relay_device_mailbox),
		(SELECT COUNT(*) FROM main.relay_device_mailbox_attachments)`).Scan(&envelopes, &references)
	if err != nil || envelopes != 0 || references != 0 {
		t.Fatalf("expired envelope kept obsolete state: envelopes=%d references=%d, %v", envelopes, references, err)
	}
}

func TestManagedRelayAttachmentChunkNeedsFreshAuthorityToAdvance(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture := newManagedAttachmentTestFixture(t, ctx)
	lease, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	expected := []byte("complete synthetic ciphertext")
	size := int64(len(expected))
	limits := relaypolicy.AttachmentLimits{MaxAttachmentBytes: size, MaxReservedBytes: size, MaxReservations: 1,
		MaxRetainedReservations: 2, MaxSenderReservedBytes: size, MaxSenderReservations: 1, MaxSenderRetained: 2, MaxTTL: time.Minute}
	mailbox, err := newRelayAttachmentMailbox(fixture.gate, lease, authorizeStoredRelayDirectRoute, limits)
	if err != nil {
		t.Fatal(err)
	}
	record, err := mailbox.reserve(ctx, fixture.binding, fixture.senderToken, relayAttachmentSubmission{
		RequestID: [32]byte{1}, RecipientID: fixture.permission.RecipientID, RecipientDeviceID: fixture.permission.RecipientDeviceID,
		EnvelopeID: strings.Repeat("b", 64), ExpiresAt: fixture.now.Add(time.Minute),
		CiphertextBytes: size, CiphertextDigest: sha256.Sum256(expected),
	})
	if err != nil {
		t.Fatal(err)
	}
	badTail := []byte("discard me")
	lostAuthority := func(_ context.Context, consume func(io.Reader) error) error {
		if err := consume(bytes.NewReader(badTail)); err != nil {
			return err
		}
		fixture.hostAvailable = false
		return nil
	}
	if _, err := mailbox.uploadChunk(ctx, fixture.binding, fixture.senderToken, record.ID, 0, int64(len(badTail)), lostAuthority); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("write advanced after host withdrawal: %v", err)
	}
	fixture.hostAvailable = true
	state, err := mailbox.uploadState(ctx, fixture.binding, fixture.senderToken, record.ID)
	if err != nil || state.offset != 0 || state.record.State != relaypolicy.AttachmentReserved {
		t.Fatalf("uncommitted file bytes advanced progress: %+v, %v", state, err)
	}
	const first = int64(7)
	if state, err := mailbox.uploadChunk(ctx, fixture.binding, fixture.senderToken, record.ID, 0, first, attachmentTestBody(bytes.NewReader(expected[:first]))); err != nil || state.offset != first {
		t.Fatalf("retry from committed offset: %+v, %v", state, err)
	}
	mustNotRead := func(context.Context, func(io.Reader) error) error {
		t.Fatal("unauthorized body reached the attachment store")
		return nil
	}
	if _, err := mailbox.uploadChunk(ctx, fixture.binding, fixture.senderToken, record.ID, 0, first, mustNotRead); !errors.Is(err, relaypolicy.ErrAttachmentConflict) {
		t.Fatalf("stale chunk offset accepted: %v", err)
	}
	if _, err := mailbox.upload(ctx, fixture.binding, fixture.senderToken, record.ID, size, mustNotRead); !errors.Is(err, relaypolicy.ErrAttachmentConflict) {
		t.Fatalf("whole upload replaced a committed prefix: %v", err)
	}
	if state, err := mailbox.uploadChunk(ctx, fixture.binding, fixture.senderToken, record.ID, first, size-first, attachmentTestBody(bytes.NewReader(expected[first:]))); err != nil || state.offset != size {
		t.Fatalf("complete staged prefix: %+v, %v", state, err)
	}
	if state, err := mailbox.finishUpload(ctx, fixture.binding, fixture.senderToken, record.ID); err != nil || state.record.State != relaypolicy.AttachmentPublished {
		t.Fatalf("qualified finalize: %+v, %v", state, err)
	}
}
