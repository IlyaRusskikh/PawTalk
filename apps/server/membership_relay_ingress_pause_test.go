//go:build linux || windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestStandaloneRelayPausedIngressDrainsAcceptedPackets(t *testing.T) {
	ctx := t.Context()
	fixture := newRelayRosterTestFixture(t)
	fixture.now = time.Now()
	keys := [2]testMemberSigner{newTestMemberSigner(71), newTestMemberSigner(72)}
	var actors [2]relayDirectRoutePairParticipant
	for i, key := range keys {
		proof := signTestRelayRoster(t, key.root, key.device, verifiedRelayRoster{}, fixture.now)
		roster := verifiedTestRelayRoster(t, proof)
		grant := []string{"pause-sender", "pause-recipient"}[i]
		issueRelayRosterTestGrant(t, fixture, grant, roster.profileID)
		observeTestRelayRoster(t, fixture, roster.profileID, proof, relayRosterAccepted, nil)
		actors[i] = relayDirectRoutePairParticipant{Device: relayDirectRoutePairDevice{roster.profileID, proof.Approval.WriterDevice},
			GrantID: grant, RosterHead: roster.head}
	}
	pairExpiry := fixture.now.Add(2 * time.Minute).UnixMilli()
	applyTestDirectRoutePair(t, &relayDirectRouteTestFixture{relaySessionTestFixture: fixture}, relayVerifiedDirectRoutePairConsent{
		Scope: fixture.scope, First: actors[0], Second: actors[1], ExpiresAtMS: pairExpiry, PolicyExpiresAtMS: pairExpiry,
	}, true, nil)
	binding := testRelayStartupBinding(fixture)
	initial := testRelayAuthorityDigest(t, fixture, startupRelayAuthority(fixture.store, binding), nil)
	_, _, secret, _ := relayHostObservationFixture()
	head := relayHostAuthorityHead{Revision: 1, Operation: strings.Repeat("a", 64), Digest: initial}
	if _, err := fixture.store.db.ExecContext(ctx, `INSERT INTO relay_server_authority (id,relay_id,generation_id,revision,operation,digest)
		VALUES (1,?,?,?,?,?)`, fixture.scope.RelayID, fixture.scope.GenerationID, head.Revision, head.Operation, head.Digest); err != nil {
		t.Fatal(err)
	}
	host := &standaloneConsentFixtureHost{t: t, secret: secret, confirmed: head}
	directory := t.TempDir()
	files, _ := openManagedAttachmentTestLease(t, t.TempDir(), fixture.scope)
	_, budget := testEmbeddedRelayBrokerConfig(t, "b")
	budget.StreamID = ""
	budget.MaxRecords = 8
	policy := standaloneConsentFixturePolicy()
	policy.broker, policy.friendRequest, policy.directConsent = nil, nil, nil
	policy.embeddedBroker, policy.directRoute = true, authorizeStoredRelayDirectRoute
	policy.queue.DeviceBrokerBudget = &budget
	policy.openEmbeddedPayload = func(scope relaypolicy.FriendCodeScope) (standaloneRelayEmbeddedPayload, error) {
		if scope != fixture.scope {
			t.Fatal("owner opened a foreign generation")
		}
		return standaloneRelayEmbeddedPayload{brokerDir: directory, files: files, close: func() {}}, nil
	}
	policy.attachments = &standaloneRelayAttachmentPolicy{limits: relaypolicy.AttachmentLimits{MaxAttachmentBytes: 32,
		MaxReservedBytes: 64, MaxReservations: 4, MaxRetainedReservations: 8, MaxSenderReservedBytes: 64,
		MaxSenderReservations: 4, MaxSenderRetained: 8, MaxTTL: time.Minute}}
	const roles = relayDirectSend | relayDirectReceive
	policy.authorize = relayRosterSessionAuthority(func(_ context.Context, _ membershipIdentityQuery, scope relaypolicy.FriendCodeScope,
		claim relaySessionClaim, required relayRequestScope, at time.Time) (relayRosterSessionWindow, error) {
		for _, actor := range actors {
			if scope == fixture.scope && actor.Device.ProfileID == claim.ProfileID && actor.Device.DeviceID == claim.DeviceID &&
				actor.RosterHead == claim.RosterHead && required&roles == required {
				return relayRosterSessionWindow{Scope: scope, Head: claim.RosterHead, GrantID: actor.GrantID,
					Allowed: roles, ExpiresMS: at.Add(time.Minute).UnixMilli()}, nil
			}
		}
		return relayRosterSessionWindow{}, errRelaySessionDenied
	})
	selected := func(policy standaloneRelayPolicy) (*relayMailboxHTTPHandler, func()) {
		t.Helper()
		handler, stop, err := prepareStandaloneRelay(ctx, fixture.store, binding, "", secret, host, policy)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return handler, stop
	}
	invalid := policy
	invalid.pausedIngress = &relayIngressPausePolicy{}
	if _, _, err := prepareStandaloneRelay(ctx, fixture.store, binding, "", secret, host, invalid); !errors.Is(err, errRelayHostObservationDenied) || host.observations != 0 {
		t.Fatalf("invalid pause reached the host: %v", err)
	}
	pressurePolicy := testRelayPressurePolicy()
	var pressureHigh atomic.Bool
	pressurePolicy.sample = func() (relayPressureSample, error) {
		cpu := uint8(40)
		if pressureHigh.Load() {
			cpu = 92
		}
		return relayPressureSample{cpuUsedPercent: cpu, memoryUsedPercent: 50, diskFreeBytes: 500, diskMeasured: true}, nil
	}
	withPressure := policy
	withPressure.resourcePressure = &pressurePolicy
	withPressure.intakeControl = &relayIngressPausePolicy{maxResponseBytes: 32}
	active, stopActive := selected(withPressure)
	control := func(gate *relayAuthorityGate, action byte, operation string) relayIntakeResult {
		t.Helper()
		command := testRelayIntakeCommand(t, binding, host.confirmed, secret, action, operation)
		head, raw, err := collectRelayIntakeControlReply(ctx, gate, command, func() bool { return true })
		var result relayIntakeResult
		if err != nil || json.Unmarshal(raw, &result) != nil || head != host.confirmed || result.Operation != operation || result.Revision != head.Revision {
			t.Fatalf("intake action %d did not attest its committed head: %s (%v)", action, raw, err)
		}
		return result
	}
	waitPressure := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if active.mailbox.gate.resourcePressure.constrained(time.Now()) == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("Relay pressure sampler did not reach constrained=%t", want)
	}
	waitPressure(false)
	activeDial := startRelayAttachmentHTTPTestServer(t, active)
	open := func(dial func(context.Context) *relayAttachmentHTTPTestPeer, index int) *relayAttachmentHTTPTestPeer {
		actor := actors[index]
		peer := dial(ctx)
		signInRelayAttachmentHTTPTestPeer(t, ctx, peer, &managedAttachmentTestFixture{relaySessionTestFixture: fixture},
			actor.Device.ProfileID, actor.Device.DeviceID, roles, keys[index].device, "1")
		return peer
	}
	sender := open(activeDial, 0)
	expiry := fixture.now.Add(40 * time.Second).UnixMilli()
	envelopeID := strings.Repeat("c", 64)
	makeSubmission := func(index int, id string, size int, expires int64) map[string]any {
		peer := actors[index].Device
		return map[string]any{"op": "submit", "recipientId": peer.ProfileID, "recipientDeviceId": peer.DeviceID,
			"envelopeId": id, "expiresAtMs": expires, "ciphertext": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, size))}
	}
	original := makeSubmission(1, envelopeID, 96, expiry)
	attachmentBytes := []byte("ciphertext attachment")
	attachmentDigest := sha256.Sum256(attachmentBytes)
	attachmentRequest := func(requestID, packet string) map[string]any {
		return map[string]any{"op": "reserveAttachment", "requestId": requestID, "recipientId": actors[1].Device.ProfileID,
			"recipientDeviceId": actors[1].Device.DeviceID, "envelopeId": packet, "expiresAtMs": expiry + 1000,
			"ciphertextBytes": len(attachmentBytes), "digest": hex.EncodeToString(attachmentDigest[:])}
	}
	var attached, pendingUpload relayAttachmentHTTPReply
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, attachmentRequest(strings.Repeat("1", 64), envelopeID)), http.StatusOK, &attached)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, attachmentRequest(strings.Repeat("2", 64), strings.Repeat("d", 64))),
		http.StatusOK, &pendingUpload)
	readRelayAttachmentHTTPTestResponse(t, sender.request(t, ctx, http.MethodPut, "application/octet-stream", attached.ObjectID, attachmentBytes),
		http.StatusOK, nil)
	original["op"], original["attachmentIds"] = "submitWithAttachments", []string{attached.ObjectID}
	var accepted map[string]string
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, original), http.StatusOK, &accepted)
	pressureHigh.Store(true)
	waitPressure(true)
	overflowSender := open(activeDial, 0)
	newUpload := attachmentRequest(strings.Repeat("4", 64), strings.Repeat("9", 64))
	var busy map[string]string
	readRelayAttachmentHTTPTestResponse(t, overflowSender.post(t, ctx, newUpload), http.StatusServiceUnavailable, &busy)
	if busy["error"] != "unavailable" {
		t.Fatalf("new reservation did not report temporary load pressure: %v", busy)
	}
	var retained relayAttachmentHTTPReply
	readRelayAttachmentHTTPTestResponse(t, overflowSender.post(t, ctx, attachmentRequest(strings.Repeat("1", 64), envelopeID)),
		http.StatusOK, &retained)
	if retained.ObjectID != attached.ObjectID || retained.State != "published" {
		t.Fatalf("pressure changed the exact prior attachment reservation: %+v", retained)
	}
	var reserved int
	if err := fixture.store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM main.relay_attachments`).Scan(&reserved); err != nil || reserved != 2 {
		t.Fatalf("new reservation changed attachment quota under pressure: %d %v", reserved, err)
	}
	readRelayAttachmentHTTPTestResponse(t, overflowSender.request(t, ctx, http.MethodPut, "application/octet-stream", pendingUpload.ObjectID, attachmentBytes),
		http.StatusServiceUnavailable, nil)
	active.mailbox.gate.runtime.discardCredential(overflowSender.credential)
	receiverWhileConstrained := open(activeDial, 1)
	var received relayMailboxCiphertextReply
	readRelayAttachmentHTTPTestResponse(t, receiverWhileConstrained.post(t, ctx, map[string]any{
		"op": "fetch", "senderId": actors[0].Device.ProfileID, "senderDeviceId": actors[0].Device.DeviceID, "envelopeId": envelopeID,
	}), http.StatusOK, &received)
	if len(received.Ciphertext) != 96 || received.ExpiresAtMS != expiry {
		t.Fatal("resource pressure changed the existing queued envelope")
	}
	downloadWhileConstrained := receiverWhileConstrained.post(t, ctx, map[string]any{
		"op": "fetchAttachment", "senderId": actors[0].Device.ProfileID, "senderDeviceId": actors[0].Device.DeviceID,
		"envelopeId": envelopeID, "objectId": attached.ObjectID, "offset": 0,
	})
	bytesWhileConstrained, err := io.ReadAll(io.LimitReader(downloadWhileConstrained.Body, int64(len(attachmentBytes)+1)))
	downloadWhileConstrained.Body.Close()
	if err != nil || downloadWhileConstrained.StatusCode != http.StatusOK || !bytes.Equal(bytesWhileConstrained, attachmentBytes) {
		t.Fatalf("resource pressure affected the existing attachment download: status=%d err=%v",
			downloadWhileConstrained.StatusCode, err)
	}
	pressureHigh.Store(false)
	waitPressure(false)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, newUpload), http.StatusOK, &retained)
	if retained.ObjectID == attached.ObjectID || retained.State != "reserved" {
		t.Fatalf("pressure recovery did not admit a fresh attachment reservation: %+v", retained)
	}
	readRelayAttachmentHTTPTestResponse(t, sender.request(t, ctx, http.MethodPut, "application/octet-stream", attached.ObjectID, attachmentBytes),
		http.StatusOK, nil)
	unpublishedID := strings.Repeat("d", 64)
	unpublished := relaypolicy.DeviceEnvelope{DeviceEnvelopeAddress: relaypolicy.DeviceEnvelopeAddress{
		DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: actors[0].Device.ProfileID,
			SenderDeviceID: actors[0].Device.DeviceID, EnvelopeID: unpublishedID},
		RecipientID: actors[1].Device.ProfileID, RecipientDeviceID: actors[1].Device.DeviceID},
		SenderGrantID: actors[0].GrantID, RecipientGrantID: actors[1].GrantID,
		ExpiresAt: time.UnixMilli(expiry), Ciphertext: bytes.Repeat([]byte{7}, 8)}
	if err := active.mailbox.gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		record, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, fixture.scope, time.Now(), active.mailbox.limits, unpublished)
		if err != nil {
			return err
		}
		if record.Sequence != 0 {
			t.Fatal("fixture did not leave an unpublished reservation")
		}
		return bindRelayEnvelopeRoute(ctx, tx, fixture.scope, record.DeviceEnvelopeKey, 1)
	}); err != nil {
		t.Fatal(err)
	}
	priorCredential := sender.credential
	command := testRelayIntakeCommand(t, binding, host.confirmed, secret, 1, strings.Repeat("1", 64))
	command[len(command)-1] ^= 0x80
	if _, _, err := collectRelayIntakeControlReply(ctx, active.mailbox.gate, command, func() bool { return true }); !errors.Is(err, errRelayHostObservationDenied) || active.mailbox.gate.pausedIngress != nil {
		t.Fatalf("invalid intake command changed the runtime: %v", err)
	}
	if result := control(active.mailbox.gate, 1, strings.Repeat("1", 64)); !result.Changed || result.Mode != relayIntakePaused {
		t.Fatalf("pause was not applied: %+v", result)
	}
	readRelayAttachmentHTTPTestResponse(t, open(activeDial, 0).post(t, ctx, makeSubmission(1, strings.Repeat("e", 64), 8, expiry)), http.StatusServiceUnavailable, nil)
	stopActive()

	binding.RuntimeID = strings.Repeat("4", 32)
	pause := policy
	pause.intakeControl = &relayIngressPausePolicy{maxResponseBytes: 32}
	wrongGeneration := binding
	wrongGeneration.Generation = strings.Repeat("7", 64)
	if handler, stop, err := prepareStandaloneRelay(ctx, fixture.store, wrongGeneration, "", secret, host, pause); err == nil {
		stop()
		t.Fatalf("another generation acquired the pause owner: %t", handler != nil)
	}
	paused, _ := selected(pause)
	if result := control(paused.mailbox.gate, 2, strings.Repeat("2", 64)); result.Changed || result.Mode != relayIntakePaused {
		t.Fatalf("restart did not retain the verified pause: %+v", result)
	}
	if result := control(paused.mailbox.gate, 1, strings.Repeat("2", 64)); result.Changed || result.Mode != relayIntakePaused {
		t.Fatalf("repeated pause changed the authority: %+v", result)
	}
	observation := func(_ context.Context, state verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		if state.head != host.confirmed || snapshot.DesiredMode != "paused-ingress" || snapshot.AppliedMode == nil ||
			*snapshot.AppliedMode != "paused-ingress" || snapshot.Health != "unknown" {
			t.Fatalf("unexpected pause status: %+v", snapshot)
		}
		return nil
	}
	if err := collectRelayRuntimeStatus(ctx, paused.mailbox, paused.mailbox.broker.(*embeddedRelayBroker), observation); err != nil {
		t.Fatal(err)
	}
	pausedDial := startRelayAttachmentHTTPTestServer(t, paused)
	stale := pausedDial(ctx)
	stale.credential = priorCredential
	readRelayAttachmentHTTPTestResponse(t, stale.post(t, ctx, original), http.StatusForbidden, nil)
	sender, receiver := open(pausedDial, 0), open(pausedDial, 1)
	var replay map[string]string
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, original), http.StatusOK, &replay)
	if accepted["sequence"] == "" || replay["sequence"] != accepted["sequence"] {
		t.Fatalf("accepted packet changed on paused replay: %v, %v", accepted, replay)
	}
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, makeSubmission(1, strings.Repeat("e", 64), 8, expiry)), http.StatusServiceUnavailable, nil)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, makeSubmission(1, unpublishedID, 8, expiry)), http.StatusServiceUnavailable, nil)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, makeSubmission(0, unpublishedID, 8, expiry)), http.StatusServiceUnavailable, nil)
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, attachmentRequest(strings.Repeat("3", 64), strings.Repeat("d", 64))),
		http.StatusServiceUnavailable, nil)
	upload := open(pausedDial, 0)
	readRelayAttachmentHTTPTestResponse(t, upload.request(t, ctx, http.MethodPut, "application/octet-stream", pendingUpload.ObjectID, attachmentBytes),
		http.StatusServiceUnavailable, nil)
	var pending relayAttachmentUploadHTTPReply
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, map[string]any{"op": "attachmentUploadOffset", "objectId": pendingUpload.ObjectID}),
		http.StatusOK, &pending)
	if pending.Offset != 0 || pending.State != "reserved" {
		t.Fatalf("pause advanced a pending attachment: %+v", pending)
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, makeSubmission(0, envelopeID, 33, expiry)), http.StatusServiceUnavailable, nil)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, makeSubmission(0, envelopeID, 8, expiry-1)), http.StatusServiceUnavailable, nil)

	receive := func(peer *relayAttachmentHTTPTestPeer, from int, size int) {
		t.Helper()
		actor := actors[from].Device
		address := map[string]any{"op": "fetch", "senderId": actor.ProfileID, "senderDeviceId": actor.DeviceID, "envelopeId": envelopeID}
		var delivered relayMailboxCiphertextReply
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, address), http.StatusOK, &delivered)
		if !bytes.Equal(delivered.Ciphertext, bytes.Repeat([]byte{7}, size)) || delivered.ExpiresAtMS != expiry {
			t.Fatalf("pause changed the delivered ciphertext or deadline: %+v", delivered)
		}
	}
	ack := func(peer *relayAttachmentHTTPTestPeer, from int, size int) {
		t.Helper()
		actor := actors[from].Device
		digest := sha256.Sum256(bytes.Repeat([]byte{7}, size))
		readRelayAttachmentHTTPTestResponse(t, peer.post(t, ctx, map[string]any{"op": "acknowledge", "senderId": actor.ProfileID,
			"senderDeviceId": actor.DeviceID, "envelopeId": envelopeID, "digest": hex.EncodeToString(digest[:])}), http.StatusOK, nil)
	}
	receive(receiver, 0, 96)
	download := receiver.post(t, ctx, map[string]any{"op": "fetchAttachment", "senderId": actors[0].Device.ProfileID,
		"senderDeviceId": actors[0].Device.DeviceID, "envelopeId": envelopeID, "objectId": attached.ObjectID, "offset": 0})
	checkRelayAttachmentHTTPTestDownload(t, download, 0, int64(len(attachmentBytes)))
	fetched := make([]byte, len(attachmentBytes))
	if _, err := io.ReadFull(download.Body, fetched); err != nil || !bytes.Equal(fetched, attachmentBytes) {
		t.Fatalf("paused attachment download differs: %v", err)
	}
	download.Body.Close()
	response := makeSubmission(0, envelopeID, 8, expiry)
	var acceptedResponse map[string]string
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, response), http.StatusOK, &acceptedResponse)
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, response), http.StatusOK, &replay)
	if acceptedResponse["sequence"] == "" || replay["sequence"] != acceptedResponse["sequence"] {
		t.Fatalf("reverse response was not immutable: %v, %v", acceptedResponse, replay)
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, makeSubmission(0, envelopeID, 9, expiry)), http.StatusForbidden, nil)
	ack(receiver, 0, 96)
	receive(sender, 1, 8)
	ack(sender, 1, 8)
	var sweep relaypolicy.DeviceMailboxCleanupSweep
	if count, err := paused.mailbox.reconcile(ctx, &sweep, 4); err != nil || count != 2 {
		t.Fatalf("pause blocked settled queue cleanup: count=%d, error=%v", count, err)
	}
	if result := control(paused.mailbox.gate, 0, strings.Repeat("3", 64)); !result.Changed || result.Mode != relayIntakeRunning {
		t.Fatalf("intake was not resumed: %+v", result)
	}
	readRelayAttachmentHTTPTestResponse(t, sender.post(t, ctx, makeSubmission(1, strings.Repeat("d", 64), 8, expiry)), http.StatusOK, nil)
	revokedAt := time.Now()
	if _, err := paused.mailbox.gate.change(ctx, strings.Repeat("e", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.Revoke(ctx, tx, revokedAt, relaypolicy.Revocation{GrantID: actors[1].GrantID})
	}); err != nil {
		t.Fatal(err)
	}
	readRelayAttachmentHTTPTestResponse(t, receiver.post(t, ctx, response), http.StatusForbidden, nil)
}

func testRelayIntakeCommand(t *testing.T, binding relayHostBinding, head relayHostAuthorityHead,
	secret [32]byte, action byte, operation string) []byte {
	t.Helper()
	command := append([]byte{relayIntakeControlOffer}, bytes.Repeat([]byte{42}, 32)...)
	command = binary.BigEndian.AppendUint64(append(command, action), uint64(head.Revision))
	for _, value := range []string{head.Operation, head.Digest, operation} {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 32 {
			t.Fatalf("invalid command fixture: %v", err)
		}
		command = append(command, decoded...)
	}
	mac, err := relayHostMAC(secret, "pawtalk-relay-intake-control-request-v1", binding.Project, binding.RelayID,
		binding.Generation, binding.RuntimeID, hex.EncodeToString(command))
	if err != nil {
		t.Fatal(err)
	}
	return append(command, mac...)
}
