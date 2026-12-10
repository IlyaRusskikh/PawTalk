package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func TestRelayOperationsAndGrantInventoryUnixOffersBindExactPeerHeadAndPurpose(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for protected Compose socket ownership")
	}
	publisher, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := publisher.gate
	gate.operations = newRelayOperations(fixture.now)
	gate.recordOperation(relayOperationStarted, 1)
	gate.recordOperationError(errRelaySessionDenied, true)
	mailbox, broker := relayDeviceMailbox{gate: gate}, &embeddedRelayBroker{}
	binding := gate.runtime.hostBinding(gate.project)
	nonce := make([]byte, 32)
	nonce[0] = 5
	transitions := host.transitions

	offer := func(mode byte, samePeer bool, cursor ...byte) ([]byte, error) {
		t.Helper()
		// Keep the socket path within the Unix sockaddr length limit.
		directory, err := os.MkdirTemp("", "paw-op-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(directory)
		path := filepath.Join(directory, "status.sock")
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if err := os.Chown(path, 0, relayComposeServerID); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0660); err != nil {
			t.Fatal(err)
		}
		evidence, ok := inspectRelayComposeCheckpointOffer(path)
		if !ok {
			t.Fatal("socket fixture missing protected offer identity")
		}
		peer := relayHostUnixPeer{pid: int32(os.Getpid()), uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}
		if !samePeer {
			peer.pid++
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveRelayRuntimeStatusOffer(t.Context(), relayHostUnixTransport{path: path, peer: peer}, evidence, mailbox, broker)
		}()
		defer func() { <-done }()
		_ = listener.SetDeadline(time.Now().Add(2 * time.Second))
		connection, err := listener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		if err := writeRelayCheckpointFrame(connection, nonce, 32); err != nil {
			return nil, err
		}
		if mode != 0 {
			if _, err := connection.Write(append([]byte{mode}, cursor...)); err != nil {
				return nil, err
			}
		}
		if err := connection.CloseWrite(); err != nil {
			return nil, err
		}
		return readRelayCheckpointFrame(connection, relayRuntimeStatusLimit)
	}
	verify := func(frame []byte, head relayHostAuthorityHead, mode byte, domain string) bool {
		if len(frame) <= 32 {
			return false
		}
		challenge := nonce
		if mode != 0 {
			challenge = append([]byte{mode}, nonce...)
		}
		digest := sha256.Sum256(frame[32:])
		mac, err := relayHostMAC(gate.secret, domain, binding.Project, binding.RelayID, binding.Generation,
			binding.RuntimeID, strconv.FormatInt(head.Revision, 10), head.Operation, head.Digest,
			hex.EncodeToString(challenge), hex.EncodeToString(digest[:]))
		return err == nil && hmac.Equal(frame[:32], mac)
	}
	const operationalDomain = "pawtalk-relay-operations-reply-v1"
	const statusDomain = "pawtalk-relay-runtime-status-reply-v1"
	frame, err := offer(relayOperationsOffer, true)
	if err != nil || !verify(frame, host.confirmed, relayOperationsOffer, operationalDomain) || verify(frame, host.confirmed, relayOperationsOffer, statusDomain) {
		t.Fatal("private operational frame did not authenticate only its own purpose", err)
	}
	var snapshot relayOperationsSnapshot
	if json.Unmarshal(frame[32:], &snapshot) != nil || snapshot.Version != 1 || len(snapshot.Windows) != 1 ||
		snapshot.Windows[0].Counts["started"] != 1 || snapshot.Windows[0].Counts["authDenied"] != 1 ||
		!snapshot.Windows[0].Partial || len(snapshot.Metrics) != 4 {
		t.Fatalf("unexpected exact operational projection: %+v", snapshot)
	}
	gate.resourcePressure = &relayPressureState{maxSampleAge: 3 * time.Second}
	gate.resourcePressure.observe(gate.clock(), testRelayPressurePolicy(),
		relayPressureSample{diskFreeBytes: 300, diskMeasured: true}, errRelayResourcePressure)
	frame, err = offer(0, true)
	if err != nil || !verify(frame, host.confirmed, 0, statusDomain) ||
		strings.Contains(string(frame[32:]), "coverageStartedAtMs") || strings.Contains(string(frame[32:]), `"disk"`) {
		t.Fatal("default status offer changed its established wire", err)
	}
	frame, err = offer(relayRuntimeStatusDiskOffer, true)
	if err != nil || !verify(frame, host.confirmed, relayRuntimeStatusDiskOffer, statusDomain) || strings.Contains(string(frame[32:]), "entries") {
		t.Fatal("disk status offer changed its established wire", err)
	}
	var status relayRuntimeStatus
	if json.Unmarshal(frame[32:], &status) != nil || status.Disk == nil || status.Disk.FreeBytes != 300 ||
		!gate.resourcePressure.constrained(gate.clock()) {
		t.Fatalf("verified disk offer lost the partial measurement or reopened ingress: %+v", status)
	}
	const inventoryDomain = "pawtalk-relay-grant-inventory-reply-v1"
	frame, err = offer(relayGrantInventoryOffer, true)
	if err != nil || !verify(frame, host.confirmed, relayGrantInventoryOffer, inventoryDomain) ||
		verify(frame, host.confirmed, relayGrantInventoryOffer, operationalDomain) {
		t.Fatal("private inventory did not authenticate only its own purpose", err)
	}
	var inventory relayGrantInventoryPage
	if json.Unmarshal(frame[32:], &inventory) != nil || inventory.Version != 1 || inventory.Entries == nil ||
		strings.Contains(string(frame[32:]), "coverageStartedAtMs") {
		t.Fatal("inventory returned an invalid or mixed snapshot")
	}
	if frame, _ := offer(relayGrantInventoryOffer, false); len(frame) != 0 {
		t.Fatal("wrong Unix process received inventory")
	}
	if frame, _ := offer(relayGrantInventoryOffer, true, []byte("not-a-cursor")...); len(frame) != 0 {
		t.Fatal("malformed cursor received inventory")
	}
	if frame, _ := offer(relayGrantInventoryOffer, true, make([]byte, relayGrantInventoryCursorLimit+1)...); len(frame) != 0 {
		t.Fatal("oversized cursor received inventory")
	}
	if frame, _ := offer(relayOperationsOffer, false); len(frame) != 0 {
		t.Fatal("wrong Unix process received operational counters")
	}
	if frame, _ := offer(7, true); len(frame) != 0 {
		t.Fatal("undeclared offer received a reply")
	}
	command := testRelayIntakeCommand(t, binding, host.confirmed, gate.secret, 1, strings.Repeat("9", 64))
	nonce = command[1:33]
	if frame, _ := offer(relayIntakeControlOffer, true, command[33:]...); len(frame) != 0 || host.transitions != transitions {
		t.Fatal("an unconfigured intake control changed authority")
	}
	gate.intakeControl = &relayIngressPausePolicy{maxResponseBytes: 32}
	if frame, _ := offer(relayIntakeControlOffer, false, command[33:]...); len(frame) != 0 || host.transitions != transitions {
		t.Fatal("the wrong Unix process changed intake")
	}
	frame, err = offer(relayIntakeControlOffer, true, command[33:]...)
	var intake relayIntakeResult
	if err != nil || len(frame) <= 32 || json.Unmarshal(frame[32:], &intake) != nil || !intake.Changed || intake.Mode != relayIntakePaused ||
		intake.Revision != host.confirmed.Revision || intake.HeadID != host.confirmed.Operation || host.transitions != transitions+2 {
		t.Fatalf("Unix intake offer did not commit the expected pause: %s (%v)", frame, err)
	}
	digest := sha256.Sum256(frame[32:])
	mac, err := relayIntakeControlReplyMAC(gate.secret, binding, host.confirmed, command, digest[:])
	if err != nil || !hmac.Equal(frame[:32], mac) {
		t.Fatal("Unix intake reply was not authenticated")
	}
	transitions = host.transitions
	if frame, _ := offer(relayIntakeControlOffer, true, command[33:]...); len(frame) != 0 || host.transitions != transitions {
		t.Fatal("stale intake command changed authority")
	}
	host.confirmed.Digest = strings.Repeat("7", 64)
	if frame, _ := offer(relayOperationsOffer, true); len(frame) != 0 || host.transitions != transitions {
		t.Fatal("stale Host head received operational counters or mutated authority")
	}
}

func TestRelayRuntimeStatusSamplesOnlyVerifiedAggregateCounters(t *testing.T) {
	ctx := t.Context()
	publisher, _, host, fixture := newDirectConsentPublisherFixture(t)
	gate := publisher.gate
	if _, err := gate.change(ctx, strings.Repeat("b", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4}),
			relaypolicy.GrantRequest{ID: "runtime-status-test", ProfileID: strings.Repeat("9", 64),
				Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Minute)})
	}); err != nil {
		t.Fatal(err)
	}
	mailbox := relayDeviceMailbox{gate: gate}
	broker := &embeddedRelayBroker{} // No stream is available and no queue usage may be inferred.
	revision := host.confirmed
	transitions := host.transitions
	sampled := false
	consume := func(_ context.Context, observation verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		t.Helper()
		if observation.head != revision || snapshot.Version != 1 || !validHexID(snapshot.ServerID, 32) ||
			snapshot.ObservedAtMS != fixture.now.UnixMilli() || snapshot.AppliedMode != nil ||
			snapshot.Health != "unknown" || snapshot.Pressure != "unknown" || len(snapshot.Metrics) != 4 || snapshot.Disk != nil {
			t.Fatalf("unexpected scope or unsupported measurements: %+v", snapshot)
		}
		for _, name := range []string{"profiles", "externalProfiles", "grantRecords"} {
			metric, present := snapshot.Metrics[name]
			if !present || metric.Value < 1 || metric.Limit != nil {
				t.Fatalf("invalid aggregate %q: %+v", name, metric)
			}
		}
		sessions := snapshot.Metrics["connections"]
		if sessions.Value != 0 || sessions.Limit == nil || *sessions.Limit != int64(gate.runtime.limits.MaxActive) {
			t.Fatalf("unexpected empty authorized session sample: %+v", sessions)
		}
		sampled = true
		return nil
	}
	if err := collectRelayRuntimeStatus(ctx, mailbox, broker, consume); err != nil || !sampled || host.transitions != transitions {
		t.Fatalf("read-only sample changed authority or failed: %v", err)
	}
	// This snapshot is already occupied. A smaller enrollment policy must
	// be visible without reclassifying or revoking any existing profiles.
	capacity := relaypolicy.Capacity{TotalProfiles: 1, ReservedMembers: 1}
	mailbox.admissionCapacity = &capacity
	if _, err := gate.change(ctx, strings.Repeat("d", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.now, testRelayAdmissionPolicy(capacity),
			relaypolicy.GrantRequest{ID: "runtime-status-over-limit", ProfileID: strings.Repeat("8", 64),
				Source: relaypolicy.OperatorGrant, ExpiresAt: fixture.now.Add(time.Minute)})
	}); !errors.Is(err, relaypolicy.ErrProfileLimit) {
		t.Fatalf("new grant at the lowered cap = %v", err)
	}
	limited := func(_ context.Context, observation verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
		profiles, external := snapshot.Metrics["profiles"], snapshot.Metrics["externalProfiles"]
		if observation.head != revision || snapshot.Pressure != "over-limit" || profiles.Limit == nil || *profiles.Limit != 1 ||
			external.Limit == nil || *external.Limit != 0 || profiles.Value < 1 || external.Value < 1 ||
			snapshot.Metrics["grantRecords"].Limit != nil {
			t.Fatalf("did not report the exact lowered admission capacity: %+v", snapshot)
		}
		return nil
	}
	if err := collectRelayRuntimeStatus(ctx, mailbox, broker, limited); err != nil || host.transitions != transitions {
		t.Fatalf("over-limit sample changed authority or failed: %v", err)
	}
	mailbox.admissionCapacity = nil
	sampled = false
	host.confirmed.Digest = strings.Repeat("7", 64)
	if err := collectRelayRuntimeStatus(ctx, mailbox, broker, consume); !errors.Is(err, errRelayHostObservationDenied) || sampled {
		t.Fatalf("mismatched Host head supplied an observation: %v", err)
	}
	host.confirmed = revision
	fence := gate.runtime.store.relayEffectFence()
	fence.Lock()
	err := collectRelayRuntimeStatus(ctx, mailbox, broker, consume)
	fence.Unlock()
	if !errors.Is(err, errRelayHostObservationDenied) || sampled {
		t.Fatalf("read competed with an existing Relay effect: %v", err)
	}
}

func TestRelayRuntimeStatusCountsOnlyCurrentlyAuthorizedCredentials(t *testing.T) {
	fixture := newRelaySessionTestFixture(t)
	runtime := fixture.runtime(t, nil)
	ctx := t.Context()
	mint := func() {
		t.Helper()
		challenge, err := runtime.begin(fixture.claim, fixture.binding)
		if err != nil {
			t.Fatal(err)
		}
		tx := fixture.tx(t)
		defer tx.Rollback()
		if _, err := runtime.finish(ctx, tx, challenge.Nonce, signRelaySessionTestChallenge(t, challenge, fixture.key), fixture.binding); err != nil {
			t.Fatal(err)
		}
	}
	sample := func(want int64) {
		t.Helper()
		tx := fixture.tx(t)
		defer tx.Rollback()
		metric, err := runtime.sampleAuthorizedSessions(ctx, tx, "")
		if err != nil || metric.Value != want || metric.Limit == nil || *metric.Limit != int64(fixture.limits.MaxActive) {
			t.Fatalf("authorized sessions = %+v, %v, want %d", metric, err, want)
		}
	}
	mint()
	fixture.now = fixture.now.Add(30 * time.Second)
	mint()
	if _, err := runtime.begin(fixture.claim, fixture.binding); err != nil {
		t.Fatal(err)
	}
	sample(2) // The pending challenge provides no credential.
	fixture.now = fixture.now.Add(90 * time.Second)
	sample(1) // Reached the first issued credential's exclusive expiry.
	if _, err := fixture.store.db.ExecContext(ctx, "UPDATE relay_session_test_authority SET enabled=0"); err != nil {
		t.Fatal(err)
	}
	sample(0) // The remaining map entry has lost its exact authority.
	runtime.mu.Lock()
	entries := len(runtime.active)
	runtime.mu.Unlock()
	if entries != 2 {
		t.Fatal("sampling mutated the established sessions")
	}
}

func TestRelayRuntimeStatusDoesNotPublishAnIncompleteSessionCount(t *testing.T) {
	publisher, _, _, fixture := newDirectConsentPublisherFixture(t)
	gate := publisher.gate
	gate.runtime.mu.Lock()
	gate.runtime.active[[32]byte{1}] = relaySessionEntry{
		Claim: relaySessionClaim{ProfileID: strings.Repeat("a", 64), DeviceID: strings.Repeat("b", 64),
			RosterHead: strings.Repeat("c", 64), Scopes: relayRequestReceive},
		Binding: [32]byte{1}, IssuedMS: fixture.now.UnixMilli(), ExpiresMS: fixture.now.Add(time.Minute).UnixMilli(),
	}
	gate.runtime.mu.Unlock()
	gate.runtime.authorize = func(ctx context.Context, _ membershipIdentityQuery, _ relaypolicy.FriendCodeScope,
		_ relaySessionClaim, _ relayRequestScope, _ time.Time) (relaySessionAuthority, error) {
		<-ctx.Done()
		return relaySessionAuthority{}, ctx.Err()
	}
	sampled := false
	err := collectRelayRuntimeStatus(t.Context(), relayDeviceMailbox{gate: gate}, &embeddedRelayBroker{},
		func(_ context.Context, _ verifiedRelayHostObservation, snapshot relayRuntimeStatus) error {
			if _, present := snapshot.Metrics["connections"]; present {
				t.Fatal("incomplete credential recheck supplied a session count")
			}
			_, sampled = snapshot.Metrics["profiles"]
			return nil
		})
	if err != nil || !sampled {
		t.Fatalf("short session-sample timeout prevented the other observations: %v", err)
	}
}

func TestRelayRuntimeStatusDiskSampleIsOptionalAndIndependentlyFresh(t *testing.T) {
	state := &relayPressureState{maxSampleAge: 3 * time.Second}
	policy := relayPressurePolicy{cpuHigh: 80, cpuLow: 50, memoryHigh: 80, memoryLow: 50, diskLow: 12, diskHigh: 20}
	now := time.Now().Truncate(time.Millisecond)
	if (*relayPressureState)(nil).diskObservation(now) != nil || state.diskObservation(now) != nil {
		t.Fatal("unobserved disk space supplied a value")
	}
	state.observe(now, policy, relayPressureSample{cpuUsedPercent: 99, diskFreeBytes: 0, diskMeasured: true}, nil)
	disk := state.diskObservation(now)
	if disk == nil || disk.ObservedAtMS != now.UnixMilli() || disk.ExpiresAtMS != now.Add(3*time.Second).UnixMilli() ||
		disk.FreeBytes != 0 || disk.Minimum != 12 || disk.Recovery != 20 {
		t.Fatalf("disk snapshot did not preserve the exact measurement and thresholds: %+v", disk)
	}
	if state.diskObservation(now.Add(3*time.Second)) != nil || state.diskObservation(now.Add(-time.Millisecond)) != nil {
		t.Fatal("an expired or future measurement remained current")
	}
	partialAt := now.Add(time.Second)
	state.observe(partialAt, policy, relayPressureSample{diskFreeBytes: 30, diskMeasured: true}, errRelayResourcePressure)
	partial := state.diskObservation(partialAt)
	if partial == nil || partial.ObservedAtMS != partialAt.UnixMilli() || partial.FreeBytes != 30 || !state.constrained(partialAt) {
		t.Fatalf("disk observation was lost or incomplete pressure reopened ingress: %+v", partial)
	}
	missingAt := partialAt.Add(time.Second)
	state.observe(missingAt, policy, relayPressureSample{}, errRelayResourcePressure)
	if state.diskObservation(missingAt) != nil {
		t.Fatal("failed disk measurement retained a previous disk snapshot")
	}
}
