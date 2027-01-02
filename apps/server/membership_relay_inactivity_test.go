//go:build linux || windows

package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

func installTestRelayInactivity(t *testing.T, gate *relayAuthorityGate, policy relayGrantInactivityPolicy) {
	t.Helper()
	if err := gate.ensureGrantActivitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	if err := gate.openGrantInactivity(t.Context(), &policy); err != nil {
		t.Fatal(err)
	}
}

func TestExactRestartInactivityOperationChecksPredecessorAndWriter(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	policy := relayGrantInactivityPolicy{idle: 2 * time.Hour, drain: time.Hour}
	if err := gate.ensureGrantActivitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	head, _, err := gate.observeCurrent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	operation := strings.Repeat("d", 64)
	wrong := head
	wrong.Digest = strings.Repeat("e", 64)
	if err := gate.openGrantInactivityExact(t.Context(), &policy, operation, &wrong,
		func(context.Context, *sql.Tx) error { return nil }); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("foreign F predecessor accepted: %v", err)
	}
	if err := gate.openGrantInactivityExact(t.Context(), &policy, operation, &head,
		func(context.Context, *sql.Tx) error { return errRelayHostObservationDenied }); !errors.Is(err, errRelayHostObservationDenied) {
		t.Fatalf("writer rejection did not abort F: %v", err)
	}
	current, _, err := gate.observeCurrent(t.Context())
	if err != nil || current != head {
		t.Fatalf("rejected F operation changed authority: %+v %v", current, err)
	}
	if err := gate.openGrantInactivityExact(t.Context(), &policy, operation, &head,
		func(context.Context, *sql.Tx) error { return nil }); err != nil {
		t.Fatalf("exact F operation failed: %v", err)
	}
	current, _, err = gate.observeCurrent(t.Context())
	if err != nil || current.Revision != head.Revision+1 || current.Operation != operation ||
		gate.grantInactivity == nil {
		t.Fatalf("exact F operation or coverage missing: %+v %v", current, err)
	}
}

func TestExactRestartInactivityFinalizesWithFreshHostWindow(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	policy := relayGrantInactivityPolicy{idle: 2 * time.Hour, drain: time.Hour}
	if err := gate.ensureGrantActivitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity = &relayGrantActivityBuffer{limit: gate.authority.maxRows,
		pending: make(map[relayGrantActivityKey]relaypolicy.GrantActivity)}
	head, _, err := gate.observeCurrent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	original := gate.transition
	var finalizeWindow time.Duration
	gate.transition = func(ctx context.Context, request relayHostTransitionRequest) (relayHostObservationResponse, error) {
		if request.Action == relayHostFinalize {
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Fatal("finalize has no deadline")
			}
			finalizeWindow = time.Until(deadline)
		}
		return original(ctx, request)
	}
	operation := strings.Repeat("d", 64)
	if err := gate.openGrantInactivityExact(t.Context(), &policy, operation, &head,
		func(context.Context, *sql.Tx) error {
			// The initial proof remains valid for this commit. Finalization
			// must receive a fresh, bounded request window afterward.
			time.Sleep(2 * time.Second)
			return nil
		}); err != nil {
		t.Fatalf("exact F settlement failed: %v", err)
	}
	if finalizeWindow < 4*time.Second || finalizeWindow > 5*time.Second {
		t.Fatalf("finalize reused the initial observation window: %v", finalizeWindow)
	}
}

func TestQualifiedRelayInactivityRetiresExactLineageAfterDrainWithoutFalseAck(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	fixture.advance = 0
	start := fixture.clock
	day := 24 * time.Hour
	inactivity := relayGrantInactivityPolicy{idle: 2 * day, drain: time.Hour}
	installTestRelayInactivity(t, gate, inactivity)
	root, child := strings.Repeat("a", 64), strings.Repeat("b", 64)
	expire := start.Add(8 * day)
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4, ReservedMembers: 2})
	admission.Grants.MaxLifetime = 10 * day
	admission.Grants.ActivePerProfile = 2
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, grant := range []relaypolicy.GrantRequest{
			{ID: "a-inactive", ProfileID: root, Source: relaypolicy.OperatorGrant, ExpiresAt: expire, DelegationDepth: 1},
			{ID: "b-dependent", ProfileID: child, Source: relaypolicy.DelegatedGrant, ExpiresAt: expire,
				ParentID: "a-inactive", IssuerProfileID: root},
			{ID: "b-independent", ProfileID: child, Source: relaypolicy.OperatorGrant, ExpiresAt: expire},
		} {
			if err := relaypolicy.IssueGrant(ctx, tx, start, admission, grant); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fixture.clock = start.Add(2 * day)
	gate.runtime.mu.Lock()
	gate.runtime.pending["dependent"] = relaySessionChallenge{Claim: relaySessionClaim{ProfileID: child}, admissionGrantID: "b-dependent"}
	gate.runtime.active[[32]byte{1}] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: root}, GrantID: "a-inactive"}
	gate.runtime.active[[32]byte{2}] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: child}, GrantID: "b-dependent"}
	gate.runtime.active[[32]byte{3}] = relaySessionEntry{Claim: relaySessionClaim{ProfileID: child}, GrantID: "b-independent"}
	gate.runtime.mu.Unlock()
	// This is an accepted inbound packet from an active participant. Merely
	// accepting that packet proves nothing about the recipient's activity.
	packet := relaypolicy.DeviceEnvelope{DeviceEnvelopeAddress: relaypolicy.DeviceEnvelopeAddress{
		DeviceEnvelopeKey: relaypolicy.DeviceEnvelopeKey{SenderID: child, SenderDeviceID: "sender-device", EnvelopeID: "during-drain"},
		RecipientID:       root, RecipientDeviceID: "recipient-device"},
		SenderGrantID: "b-independent", RecipientGrantID: "a-inactive", ExpiresAt: fixture.clock.Add(2 * time.Hour), Ciphertext: []byte("fixture")}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := relaypolicy.ReserveDeviceEnvelope(ctx, tx, fixture.scope, fixture.clock, relaypolicy.FriendRequestQueueLimits{
			MaxEnvelopeBytes: 32, MaxReservedBytes: 64, MaxReservations: 4}, packet)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	broker := &relayDeviceMailboxTestBroker{}
	sequence, err := relaypolicy.PublishDeviceEnvelope(ctx, gate.authority.db, broker, fixture.scope, gate.clock, packet)
	if err != nil || sequence == 0 {
		t.Fatalf("failed to publish accepted fixture packet: %d %v", sequence, err)
	}
	gate.recordGrantActivity(child, "b-independent", relaypolicy.GrantActivity{ReceivedMS: fixture.clock.UnixMilli()})
	gate.recordGrantActivity(child, "b-dependent", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	before := fixture.transitions
	if err := gate.retireInactiveGrants(ctx); err != nil || fixture.transitions != before {
		t.Fatalf("inactivity changed prior to full drain interval: %v", err)
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := relaypolicy.ActiveGrantExpiry(ctx, tx, gate.clock().UnixMilli(), root, "a-inactive")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fixture.clock = start.Add(inactivity.retirementAge())
	if err := gate.retireInactiveGrants(ctx); err != nil || fixture.transitions != before {
		t.Fatalf("unflushed activity was ignored: %v", err)
	}
	if err := gate.flushGrantActivity(ctx); err != nil {
		t.Fatal(err)
	}
	before = fixture.transitions
	if err := gate.retireInactiveGrants(ctx); err != nil || fixture.transitions != before+2 {
		t.Fatalf("expected one verified retirement transition: %v, %d → %d", err, before, fixture.transitions)
	}
	gate.runtime.mu.Lock()
	_, rootLive := gate.runtime.active[[32]byte{1}]
	_, childLive := gate.runtime.active[[32]byte{2}]
	_, independentLive := gate.runtime.active[[32]byte{3}]
	_, childPending := gate.runtime.pending["dependent"]
	gate.runtime.mu.Unlock()
	if rootLive || childLive || !independentLive || childPending {
		t.Fatal("retirement did not invalidate only the exact revoked lineage")
	}
	if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := relaypolicy.ActiveGrantExpiry(ctx, tx, gate.clock().UnixMilli(), root, "a-inactive"); !errors.Is(err, relaypolicy.ErrGrantNotFound) {
			t.Fatalf("inactive root remained live: %v", err)
		}
		if _, err := relaypolicy.ActiveGrantExpiry(ctx, tx, gate.clock().UnixMilli(), child, "b-dependent"); !errors.Is(err, relaypolicy.ErrGrantNotFound) {
			t.Fatalf("dependent basis remained live: %v", err)
		}
		if _, err := relaypolicy.ActiveGrantExpiry(ctx, tx, gate.clock().UnixMilli(), child, "b-independent"); err != nil {
			t.Fatalf("retirement evicted a live independent basis: %v", err)
		}
		acked, err := relaypolicy.DeviceEnvelopeAcknowledged(ctx, tx, fixture.scope, packet.DeviceEnvelopeKey)
		if err != nil || acked || broker.deletes != 0 || broker.record == nil || broker.record.Sequence != sequence {
			t.Fatalf("retirement acknowledged/deleted accepted packet: %v %v", acked, err)
		}
		var reason string
		var at int64
		if err := tx.QueryRowContext(ctx, `SELECT grant_id,retired_ms FROM main.relay_inactivity_revocations`).Scan(&reason, &at); err != nil ||
			reason != "a-inactive" || at != gate.clock().UnixMilli() {
			t.Fatalf("wrong inactivity audit row: %s %d %v", reason, at, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := gate.retireInactiveGrants(ctx); err != nil || fixture.transitions != before+2 {
		t.Fatalf("completed retirement was not idempotent: %v", err)
	}
	reset := gate.authority
	reset.scope.GenerationID = strings.Repeat("e", 64)
	genesis, err := planRelayGenesis(ctx, reset.scope, strings.Repeat("f", 64))
	if err != nil {
		t.Fatal(err)
	}
	if err := reset.resetGeneration(ctx, fixture.scope, genesis); err != nil {
		t.Fatal(err)
	}
	var retained int
	if err := reset.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM main.relay_inactivity_coverage) +
		(SELECT COUNT(*) FROM main.relay_inactivity_revocations)`).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("reset kept previous-generation inactivity authority: %d %v", retained, err)
	}
}

func TestQualifiedRelayInactivityCoverageAcrossCleanStopAndCrash(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	fixture.advance = 0
	start := fixture.clock
	day := 24 * time.Hour
	policy := relayGrantInactivityPolicy{drain: time.Hour}
	installTestRelayInactivity(t, gate, policy)
	profile := strings.Repeat("a", 64)
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	admission.Grants.MaxLifetime = 180 * day
	if _, err := gate.change(ctx, strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, start, admission, relaypolicy.GrantRequest{ID: "idle-root", ProfileID: profile,
			Source: relaypolicy.OperatorGrant, ExpiresAt: start.Add(160 * day)})
	}); err != nil {
		t.Fatal(err)
	}
	fixture.clock = start.Add(60 * day)
	gate.recordGrantActivity(profile, "idle-root", relaypolicy.GrantActivity{ConnectedMS: start.UnixMilli()})
	if err := gate.closeGrantInactivity(ctx); err != nil || !gate.runtime.closed {
		t.Fatalf("clean shutdown did not seal pending observations and close the runtime: %v", err)
	}
	restart := func(runtimeID string) {
		t.Helper()
		binding := gate.runtime.hostBinding(gate.project)
		binding.RuntimeID = strings.Repeat(runtimeID, 32)
		runtime, err := newManagedRelaySessionRuntime(fixture.runtime.store, binding, gate.runtime.limits,
			gate.clock, gate.runtime.authorize)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(runtime.stop)
		gate.runtime = runtime
		gate.grantInactivity = nil
	}
	fixture.clock = start.Add(61 * day)
	restart("a")
	installTestRelayInactivity(t, gate, policy)
	if coverage := gate.grantInactivity.coverage; coverage.sinceMS != start.UnixMilli() || coverage.clean {
		t.Fatalf("a verified normal restart lost coverage: %+v", coverage)
	}
	fixture.clock = start.Add(relaypolicy.DefaultGrantInactivity).Add(time.Hour - time.Millisecond)
	before := fixture.transitions
	if err := gate.retireInactiveGrants(ctx); err != nil || fixture.transitions != before {
		t.Fatalf("default 90-day limit was not respected: %v", err)
	}
	// A loss of the in-memory tail means a reopen cannot infer silence from
	// the otherwise valid old rows. The new runtime must restart coverage.
	gate.recordGrantActivity(profile, "idle-root", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	gate.runtime.stop()
	fixture.clock = start.Add(91 * day)
	restart("b")
	installTestRelayInactivity(t, gate, policy)
	if coverage := gate.grantInactivity.coverage; coverage.sinceMS != fixture.clock.UnixMilli() || coverage.clean {
		t.Fatalf("dirty restart accepted obsolete coverage: %+v", coverage)
	}
	before = fixture.transitions
	if err := gate.retireInactiveGrants(ctx); err != nil || fixture.transitions != before {
		t.Fatalf("uncertain crash-tail activity did not protect the old grant: %v", err)
	}
	if err := gate.closeGrantInactivity(ctx); err != nil {
		t.Fatal(err)
	}
	restart("c")
	if err := gate.openGrantInactivity(ctx, nil); err != nil {
		t.Fatal(err)
	}
	fixture.clock = fixture.clock.Add(day)
	gate.runtime.stop()
	restart("d")
	installTestRelayInactivity(t, gate, policy)
	if coverage := gate.grantInactivity.coverage; coverage.sinceMS != fixture.clock.UnixMilli() {
		t.Fatalf("an untracked launch did not break coverage continuity: %+v", coverage)
	}
}

func TestManagedDrainFlushesActivityWithoutClaimingCleanShutdown(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	fixture.advance = 0
	policy := relayGrantInactivityPolicy{idle: 2 * time.Hour, drain: time.Hour}
	installTestRelayInactivity(t, gate, policy)
	before := gate.grantInactivity.coverage
	profile := strings.Repeat("a", 64)
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	if _, err := gate.change(t.Context(), strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.clock, admission, relaypolicy.GrantRequest{
			ID: "managed-pause", ProfileID: profile, Source: relaypolicy.OperatorGrant,
			ExpiresAt: fixture.clock.Add(24 * time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	gate.recordGrantActivity(profile, "managed-pause", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	if err := gate.pauseGrantInactivity(t.Context()); err != nil {
		t.Fatal(err)
	}
	gate.grantInactivity = nil
	reused, err := gate.reuseOpenGrantInactivity(t.Context(), &policy)
	if err != nil || !reused || gate.grantInactivity == nil || gate.grantInactivity.coverage != before {
		t.Fatalf("same-process reopen lost dirty coverage: reused=%v, coverage=%+v, err=%v",
			reused, gate.grantInactivity, err)
	}
	gate.grantActivity.mu.Lock()
	pending := len(gate.grantActivity.pending)
	gate.grantActivity.mu.Unlock()
	if pending != 0 {
		t.Fatalf("managed drain discarded %d unflushed observations", pending)
	}
	// A second exact owner on this process must inherit dirty coverage. A
	// no-op managed drain cannot publish a hidden F successor that invalidates
	// the Host capacity OPEN currently being prepared.
	beforePause := fixture.transitions
	if err := gate.pauseGrantInactivity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if fixture.transitions != beforePause || gate.grantInactivity.coverage.clean {
		t.Fatal("managed owner drain cleaned coverage or advanced F without activity")
	}
}

func TestManagedActivityRecoveryRetainsPendingPrefixUntilFreshHostProof(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	fixture.advance = 0
	policy := relayGrantInactivityPolicy{idle: 2 * time.Hour, drain: time.Hour}
	installTestRelayInactivity(t, gate, policy)
	profile := strings.Repeat("a", 64)
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	if _, err := gate.change(t.Context(), strings.Repeat("2", 64), func(ctx context.Context, tx *sql.Tx) error {
		return relaypolicy.IssueGrant(ctx, tx, fixture.clock, admission, relaypolicy.GrantRequest{
			ID: "recover-pause", ProfileID: profile, Source: relaypolicy.OperatorGrant,
			ExpiresAt: fixture.clock.Add(24 * time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	gate.recordGrantActivity(profile, "recover-pause", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	observe := gate.observe
	gate.observe = func(context.Context, relayHostObservationRequest) (relayHostObservationResponse, error) {
		return relayHostObservationResponse{}, errRelayHostObservationDenied
	}
	if err := gate.pauseGrantInactivity(t.Context()); err == nil {
		t.Fatal("pause accepted unflushed activity without Host proof")
	}
	recovery := &relayManagedInactivityRecovery{}
	recovery.retain(gate)
	if err := recovery.reconcile(t.Context()); !errors.Is(err, errRelayCapacityHostRefreshPending) || recovery.gate != gate {
		t.Fatalf("unavailable Host discarded pending observations: %v", err)
	}
	gate.runtime.mu.Lock()
	closed := gate.runtime.closed
	gate.runtime.mu.Unlock()
	if closed {
		t.Fatal("recovery stopped the runtime before persisting its accepted activity")
	}
	gate.observe = observe
	before := fixture.transitions
	if err := recovery.reconcile(t.Context()); !errors.Is(err, errRelayCapacityHostRefreshPending) ||
		recovery.gate != nil || fixture.transitions != before+2 {
		t.Fatalf("recovery failed to commit the prefix and require fresh proof: error=%v retained=%t transitions=%d before=%d",
			err, recovery.gate != nil, fixture.transitions, before)
	}
	gate.grantActivity.mu.Lock()
	pending := len(gate.grantActivity.pending)
	gate.grantActivity.mu.Unlock()
	gate.runtime.mu.Lock()
	closed = gate.runtime.closed
	gate.runtime.mu.Unlock()
	if pending != 0 || !closed || recovery.reconcile(t.Context()) != nil {
		t.Fatalf("recovery did not finish exactly once: pending=%d closed=%t", pending, closed)
	}
	tx, err := fixture.runtime.store.db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	lineage, err := relaypolicy.ReadGrantLineageActivity(t.Context(), tx, fixture.scope,
		fixture.clock.UnixMilli(), "recover-pause")
	if err != nil || len(lineage) != 1 || lineage[0].LatestMS != fixture.clock.UnixMilli() {
		t.Fatalf("accepted activity was not durable after recovery: lineage=%+v error=%v", lineage, err)
	}
}

func TestManagedActivityRecoveryCannotReopenAfterIncompleteCoverage(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	installTestRelayInactivity(t, gate, relayGrantInactivityPolicy{idle: 2 * time.Hour, drain: time.Hour})
	gate.grantActivity.mu.Lock()
	gate.grantActivity.incomplete = true
	gate.grantActivity.mu.Unlock()
	recovery := &relayManagedInactivityRecovery{}
	recovery.retain(gate)
	if err := recovery.reconcile(t.Context()); !errors.Is(err, errRelayCapacityHostRefreshPending) || recovery.gate != gate {
		t.Fatalf("incomplete coverage permitted a replacement owner: %v", err)
	}
	gate.runtime.mu.Lock()
	closed := gate.runtime.closed
	gate.runtime.mu.Unlock()
	if closed {
		t.Fatal("incomplete coverage lost its retained runtime before a safe recovery")
	}
}

func TestProtectedAuthorityMutationCommitsAcceptedActivityBeforeHostSuccessor(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	gate := fixture.gate
	fixture.advance = 0
	installTestRelayInactivity(t, gate, relayGrantInactivityPolicy{idle: 2 * time.Hour, drain: time.Hour})
	profile := strings.Repeat("a", 64)
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	admission.Grants.ActivePerProfile = 2
	issue := func(id, operation string) error {
		_, err := gate.change(t.Context(), strings.Repeat(operation, 64), func(ctx context.Context, tx *sql.Tx) error {
			return relaypolicy.IssueGrant(ctx, tx, fixture.clock, admission, relaypolicy.GrantRequest{
				ID: id, ProfileID: profile, Source: relaypolicy.OperatorGrant,
				ExpiresAt: fixture.clock.Add(24 * time.Hour)})
		})
		return err
	}
	if err := issue("first", "2"); err != nil {
		t.Fatal(err)
	}
	gate.recordGrantActivity(profile, "first", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	failed := errors.New("synthetic authority mutation rollback")
	if _, err := gate.change(t.Context(), strings.Repeat("4", 64), func(context.Context, *sql.Tx) error {
		return failed
	}); !errors.Is(err, failed) {
		t.Fatalf("failed authority mutation did not roll back: %v", err)
	}
	gate.grantActivity.mu.Lock()
	stillPending := len(gate.grantActivity.pending)
	gate.grantActivity.mu.Unlock()
	if stillPending != 1 {
		t.Fatal("failed authority mutation discarded accepted activity")
	}
	if err := issue("second", "3"); err != nil {
		t.Fatal(err)
	}
	gate.grantActivity.mu.Lock()
	pending := len(gate.grantActivity.pending)
	gate.grantActivity.mu.Unlock()
	if pending != 0 {
		t.Fatalf("protected successor left %d accepted observations in RAM", pending)
	}
	tx, err := fixture.runtime.store.db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	lineage, err := relaypolicy.ReadGrantLineageActivity(t.Context(), tx, fixture.scope,
		fixture.clock.UnixMilli(), "first")
	if err != nil || len(lineage) != 1 || lineage[0].LatestMS != fixture.clock.UnixMilli() {
		t.Fatalf("protected successor omitted durable prior activity: lineage=%+v error=%v", lineage, err)
	}
}

func TestQualifiedRelayInactivitySoftFenceUsesExactPendingAndDurableLineage(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	ctx, gate := t.Context(), fixture.gate
	fixture.advance = 0
	start := fixture.clock
	policy := relayGrantInactivityPolicy{idle: time.Hour, drain: time.Minute}
	installTestRelayInactivity(t, gate, policy)
	root, child := strings.Repeat("a", 64), strings.Repeat("b", 64)
	expire := start.Add(5 * time.Hour)
	admission := testRelayAdmissionPolicy(relaypolicy.Capacity{TotalProfiles: 4})
	admission.Grants.ActivePerProfile = 3
	if _, err := gate.change(ctx, strings.Repeat("1", 64), func(ctx context.Context, tx *sql.Tx) error {
		for _, grant := range []relaypolicy.GrantRequest{
			{ID: "parent", ProfileID: root, Source: relaypolicy.OperatorGrant, ExpiresAt: expire, DelegationDepth: 1},
			{ID: "sibling-basis", ProfileID: root, Source: relaypolicy.OperatorGrant, ExpiresAt: expire},
			{ID: "child", ProfileID: child, Source: relaypolicy.DelegatedGrant, ExpiresAt: expire,
				ParentID: "parent", IssuerProfileID: root},
			{ID: "independent", ProfileID: child, Source: relaypolicy.OperatorGrant, ExpiresAt: expire},
		} {
			if err := relaypolicy.IssueGrant(ctx, tx, start, admission, grant); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	at := func(offset time.Duration) { fixture.clock = start.Add(offset) }
	check := func(first, second string, want error) {
		t.Helper()
		if err := gate.withCurrent(ctx, func(ctx context.Context, tx *sql.Tx) error {
			checkNew := gate.checkNewGrantWork(ctx, tx, gate.clock())
			var err error
			if checkNew != nil {
				err = checkNew(first, second)
			}
			if !errors.Is(err, want) {
				t.Fatalf("fresh work under %s/%s got %v; wanted %v", first, second, err, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	at(time.Hour - time.Millisecond)
	check("parent", "child", nil)
	at(time.Hour)
	check("parent", "child", errRelayIngressPaused)
	gate.recordGrantActivity(root, "sibling-basis", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	gate.recordGrantActivity(child, "child", relaypolicy.GrantActivity{ReceivedMS: fixture.clock.UnixMilli()})
	gate.recordGrantActivity(child, "independent", relaypolicy.GrantActivity{ReceivedMS: fixture.clock.UnixMilli()})
	check("child", "independent", errRelayIngressPaused)
	check("independent", "sibling-basis", nil)
	check("sibling-basis", "sibling-basis", nil) // Own-device direction shares one basis.
	gate.recordGrantActivity(root, "parent", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	check("child", "parent", nil)
	if err := gate.flushGrantActivity(ctx); err != nil {
		t.Fatal(err)
	}
	check("child", "parent", nil)
	at(2*time.Hour + time.Minute)
	gate.recordGrantActivity(child, "independent", relaypolicy.GrantActivity{ReceivedMS: fixture.clock.UnixMilli()})
	if err := gate.flushGrantActivity(ctx); err != nil {
		t.Fatal(err)
	}
	if err := gate.retireInactiveGrants(ctx); err != nil {
		t.Fatal(err)
	}
	gate.recordGrantActivity(root, "parent", relaypolicy.GrantActivity{ConnectedMS: fixture.clock.UnixMilli()})
	check("parent", "independent", relaypolicy.ErrGrantNotFound)
	check("independent", "independent", nil)
}
