//go:build linux || windows

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagedRelayLifecycleRetainsDrainUntilNewCommand(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	community := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	})
	lifecycle := newManagedRelayLifecycleHTTP(community)
	var prepared, released atomic.Int32
	releaseEntered, releaseResume := make(chan struct{}), make(chan struct{})
	owner := func(_ context.Context, store *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		if store != fixture.runtime.store {
			t.Error("managed owner received a foreign Community writer")
		}
		generation := prepared.Add(1)
		relay := newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler)
		return relay, func() {
			released.Add(1)
			if generation == 1 {
				close(releaseEntered)
				<-releaseResume
			}
		}, nil
	}
	first, drainOperation, second := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	commandDigest := strings.Repeat("f", 64)
	persist := func(context.Context) error { return nil }
	if lifecycle.installPrepared(http.NotFoundHandler(), func() {}) ||
		lifecycle.reopenQualified(t.Context(), fixture.runtime, "", owner) == nil {
		t.Fatal("managed Relay bypassed its Host OPEN gate")
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, first, commandDigest, persist); err != nil {
		t.Fatalf("initial qualified OPEN: %v", err)
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, first, commandDigest, persist); err != nil || prepared.Load() != 1 {
		t.Fatalf("duplicate OPEN changed owner: %v, preparations %d", err, prepared.Load())
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, second, commandDigest, persist); err == nil {
		t.Fatal("same command revision accepted different operation")
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, first, strings.Repeat("e", 64), persist); err == nil {
		t.Fatal("same operation accepted a changed Host command")
	}
	request := func(path string) int {
		response := httptest.NewRecorder()
		lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		return response.Code
	}
	if request("/healthz") != http.StatusNoContent || prepared.Load() != 1 {
		t.Fatal("Community or qualified Relay owner was lost")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	drained := make(chan error, 1)
	go func() { drained <- lifecycle.drainManaged(ctx, 2, drainOperation, commandDigest) }()
	select {
	case <-releaseEntered:
	case <-ctx.Done():
		t.Fatal("managed DRAIN did not reach owner release")
	}
	if request("/healthz") != http.StatusNoContent || request(relayMailboxHTTPPath) != http.StatusServiceUnavailable ||
		request(relayTypingHTTPPath) != http.StatusServiceUnavailable {
		t.Fatal("Community stopped or Relay admitted traffic during drain")
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 3, second, commandDigest, persist); err == nil {
		t.Fatal("OPEN raced an unfinished DRAINED acknowledgment")
	}
	close(releaseResume)
	if err := <-drained; err != nil || released.Load() != 1 {
		t.Fatalf("managed drain = %v, releases %d", err, released.Load())
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, first, commandDigest, persist); err == nil ||
		lifecycle.publishPreparedAtEpoch(lifecycle.epoch, http.NotFoundHandler(), func() {}) {
		t.Fatal("stale OPEN or direct publication bypassed DRAINED latch")
	}
	if err := lifecycle.drainManaged(t.Context(), 2, drainOperation, commandDigest); err != nil {
		t.Fatalf("duplicate DRAIN: %v", err)
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 3, second, commandDigest, persist); err != nil || prepared.Load() != 2 {
		t.Fatalf("new qualified OPEN = %v, preparations %d", err, prepared.Load())
	}
	if err := lifecycle.drainManaged(t.Context(), 4, strings.Repeat("4", 64), commandDigest); err != nil || released.Load() != 2 {
		t.Fatalf("final DRAIN = %v, releases %d", err, released.Load())
	}
}

func TestManagedRelayLifecycleTimeoutRetainsClosedCommand(t *testing.T) {
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	lifecycle.mu.Lock()
	lifecycle.managedClosed = true
	lifecycle.managedRevision = 1
	lifecycle.managedAction = "OPEN"
	lifecycle.managedOperation = strings.Repeat("1", 64)
	lifecycle.managedCommandDigest = strings.Repeat("f", 64)
	lifecycle.preparing = true
	lifecycle.preparingDone = make(chan struct{})
	lifecycle.mu.Unlock()
	entered, resume := make(chan struct{}), make(chan struct{})
	// This directly installs a synthetic active generation after the command
	// latch was opened; the ordinary installPrepared path stays prohibited.
	if !lifecycle.publishPreparedAtEpoch(lifecycle.epoch, http.NotFoundHandler(), func() {
		close(entered)
		<-resume
	}) {
		t.Fatal("synthetic managed generation refused")
	}
	lifecycle.mu.Lock()
	lifecycle.preparing = false
	close(lifecycle.preparingDone)
	lifecycle.preparingDone = nil
	lifecycle.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	op := strings.Repeat("2", 64)
	if err := lifecycle.drainManaged(ctx, 2, op, strings.Repeat("f", 64)); err != context.DeadlineExceeded {
		t.Fatalf("drain timeout = %v", err)
	}
	<-entered
	if !lifecycle.managedClosed || !lifecycle.managedDraining ||
		lifecycle.publishPreparedAtEpoch(lifecycle.epoch, http.NotFoundHandler(), func() {}) {
		t.Fatal("timeout reopened or released the closed latch")
	}
	close(resume)
	if err := lifecycle.drainManaged(t.Context(), 2, op, strings.Repeat("f", 64)); err != nil || lifecycle.managedDraining {
		t.Fatalf("same-command drain retry = %v", err)
	}
}

func TestManagedRelayLifecycleDuplicateOpenWaitsWithoutOpeningAdmission(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	entered, resume := make(chan struct{}), make(chan struct{})
	var preparations atomic.Int32
	owner := func(_ context.Context, _ *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		preparations.Add(1)
		close(entered)
		<-resume
		return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler), func() {}, nil
	}
	op := strings.Repeat("a", 64)
	persist := func(context.Context) error { return nil }
	first := make(chan error, 1)
	go func() {
		first <- lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, op, strings.Repeat("f", 64), persist)
	}()
	<-entered
	response := httptest.NewRecorder()
	lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, relayMailboxHTTPPath, nil))
	if response.Code != http.StatusServiceUnavailable || !lifecycle.managedClosed {
		t.Fatal("Relay admission opened during Host-qualified preparation")
	}
	duplicateCtx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := lifecycle.openManagedQualified(duplicateCtx, fixture.runtime, "", owner, 1, op, strings.Repeat("f", 64), persist); err != context.DeadlineExceeded {
		t.Fatalf("duplicate OPEN did not wait for the in-flight command: %v", err)
	}
	close(resume)
	if err := <-first; err != nil {
		t.Fatalf("first OPEN: %v", err)
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, op, strings.Repeat("f", 64), persist); err != nil || preparations.Load() != 1 {
		t.Fatalf("duplicate OPEN: %v, preparations %d", err, preparations.Load())
	}
	if err := lifecycle.drainManaged(t.Context(), 2, strings.Repeat("b", 64), strings.Repeat("f", 64)); err != nil {
		t.Fatal(err)
	}
}

func TestManagedRelayLifecycleClosedLatchFencesActiveHandler(t *testing.T) {
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	var admitted atomic.Int32
	lifecycle.mu.Lock()
	lifecycle.active = &relayLifecycleInstance{handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		admitted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}), release: func() {}, drained: make(chan struct{}), released: make(chan struct{})}
	lifecycle.mu.Unlock()
	response := httptest.NewRecorder()
	lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, relayMailboxHTTPPath, nil))
	if response.Code != http.StatusServiceUnavailable || admitted.Load() != 0 {
		t.Fatal("closed Host latch admitted request before instance drain")
	}
}

func TestManagedRelayLifecyclePersistsProjectionBeforeAdmission(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	var released, committed atomic.Int32
	owner := func(_ context.Context, _ *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler),
			func() { released.Add(1) }, nil
	}
	op, commandDigest := strings.Repeat("a", 64), strings.Repeat("f", 64)
	failed := errors.New("projection commit failed")
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, op, commandDigest,
		func(context.Context) error { return failed }); !errors.Is(err, failed) {
		t.Fatalf("failed S commit returned %v", err)
	}
	response := httptest.NewRecorder()
	lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, relayMailboxHTTPPath, nil))
	if response.Code != http.StatusServiceUnavailable || released.Load() != 1 || !lifecycle.managedClosed {
		t.Fatal("failed S commit published Relay or leaked prepared owner")
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, op, commandDigest,
		func(context.Context) error {
			if !lifecycle.managedClosed {
				t.Error("Relay opened before S commit")
			}
			committed.Add(1)
			return nil
		}); err != nil || committed.Load() != 1 {
		t.Fatalf("same-command retry after S failure: %v, commits %d", err, committed.Load())
	}
	if err := lifecycle.drainManaged(t.Context(), 2, strings.Repeat("b", 64), strings.Repeat("e", 64)); err != nil || released.Load() != 2 {
		t.Fatalf("final drain: %v, releases %d", err, released.Load())
	}
}

func TestManagedRelayLifecycleDirectCloseRequiresNewHostCommand(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
	owner := func(_ context.Context, _ *membershipStore, _ string) (*relayMailboxHTTPHandler, func(), error) {
		return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler), func() {}, nil
	}
	persist := func(context.Context) error { return nil }
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, first, first, persist); err != nil {
		t.Fatal(err)
	}
	// This models a local Host-loss close without a new authenticated command.
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 1, first, first, persist); err == nil {
		t.Fatal("old OPEN replay bypassed the local Host-loss close")
	}
	if err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 2, second, second, persist); err != nil {
		t.Fatalf("fresh Host command could not reopen after local close: %v", err)
	}
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestManagedRelaySuccessorReportsBoundedPreparationAndPersistStages(t *testing.T) {
	fixture := newProtectedRelayEnrollmentTestFixture(t)
	for _, stage := range []string{"PREPARE", "PERSIST"} {
		t.Run(stage, func(t *testing.T) {
			lifecycle := newManagedRelayLifecycleHTTP(http.NotFoundHandler())
			lifecycle.managedRevision = 5
			lifecycle.managedAction = "DRAIN"
			var owner standaloneRelayOwner
			persist := func(context.Context) error { return nil }
			if stage == "PREPARE" {
				owner = func(context.Context, *membershipStore, string) (*relayMailboxHTTPHandler, func(), error) {
					return nil, nil, errRelayHostObservationDenied
				}
			} else {
				owner = func(context.Context, *membershipStore, string) (*relayMailboxHTTPHandler, func(), error) {
					return newRelayMailboxHTTPHandler(relayDeviceMailbox{gate: fixture.gate}, 1).(*relayMailboxHTTPHandler),
						func() {}, nil
				}
				persist = func(context.Context) error { return errRelayHostObservationDenied }
			}
			err := lifecycle.openManagedQualified(t.Context(), fixture.runtime, "", owner, 6,
				strings.Repeat("a", 64), strings.Repeat("b", 64), persist)
			if !errors.Is(err, errRelayHostObservationDenied) ||
				relayCapacityDriverStateCode(err) != "CAPACITY_OWNER_"+stage ||
				lifecycle.active != nil || !lifecycle.managedClosed {
				t.Fatalf("failed successor stage: error=%v active=%v closed=%v", err,
					lifecycle.active != nil, lifecycle.managedClosed)
			}
		})
	}
}

func TestQualifiedRelayStartupFailureHasBoundedPhaseCode(t *testing.T) {
	_, _, err := prepareStandaloneRelayWithStartup(t.Context(), t.Context(), nil,
		relayHostBinding{}, "", [32]byte{}, nil,
		standaloneRelayPolicy{qualifiedCapacity: &relayCapacitySnapshot{}})
	if !errors.Is(err, errRelayCapacityApplication) ||
		relayCapacityDriverStateCode(err) != "CAPACITY_OWNER_PREPARE_PHASE_0" {
		t.Fatalf("qualified startup failure lost phase or cause: %v", err)
	}
}
