package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagedRelayAuthorityTransitionClosesAdmissionWithoutWaitingForCurrentRequest(t *testing.T) {
	community := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	lifecycle := newManagedRelayLifecycleHTTP(community)
	entered, resume := make(chan struct{}), make(chan struct{})
	lifecycle.mu.Lock()
	lifecycle.active = &relayLifecycleInstance{handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		lifecycle.closeManagedAdmissionForAuthorityTransition()
		<-resume
		w.WriteHeader(http.StatusAccepted)
	}), drained: make(chan struct{}), released: make(chan struct{})}
	lifecycle.managedClosed = false
	lifecycle.managedAction = "OPEN"
	lifecycle.mu.Unlock()
	finished := make(chan int, 1)
	go func() {
		response := httptest.NewRecorder()
		lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, relayCapabilityPath, nil))
		finished <- response.Code
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("in-flight request did not reach authority transition")
	}
	for _, tc := range []struct {
		path string
		want int
	}{{relayCapabilityPath, http.StatusServiceUnavailable}, {"/api/config", http.StatusNoContent}} {
		response := httptest.NewRecorder()
		lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if response.Code != tc.want {
			t.Fatalf("during transition %s returned %d, want %d", tc.path, response.Code, tc.want)
		}
	}
	close(resume)
	select {
	case code := <-finished:
		if code != http.StatusAccepted {
			t.Fatalf("in-flight response = %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("authority transition deadlocked its in-flight request")
	}
}

func TestStandaloneRelayLifecycleDrainsOnlyRelayAndDepartureRequests(t *testing.T) {
	bound := []struct{ method, path string }{
		{http.MethodGet, relayCapabilityPath},
		{http.MethodPost, relayMailboxHTTPPath},
		{http.MethodPost, relayEnrollmentPreparePath},
		{http.MethodPost, relayInvitationUsePath},
		{http.MethodPost, relayOperatorIssuePath},
		{http.MethodPost, "/api/v3/member/leave"},
		{http.MethodPost, "/api/v3/moderation/member/kick"},
		{http.MethodPost, "/api/v3/moderation/member/ban"},
	}
	for _, tc := range bound {
		t.Run(tc.path, func(t *testing.T) {
			var released atomic.Int32
			entered, resume := make(chan struct{}), make(chan struct{})
			community := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/healthz" || r.URL.Path == "/voice" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				http.NotFound(w, r)
			})
			active := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				close(entered)
				<-resume
				if released.Load() != 0 {
					t.Error("Relay handler continued after release")
				}
				w.WriteHeader(http.StatusAccepted)
			})
			lifecycle := newRelayLifecycleHTTP(community)
			if !lifecycle.installPrepared(active, func() { released.Add(1) }) {
				t.Fatal("initial Relay handler refused")
			}
			finished := make(chan int, 1)
			go func() {
				response := httptest.NewRecorder()
				lifecycle.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
				finished <- response.Code
			}()
			<-entered
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			drained := make(chan error, 1)
			go func() { drained <- lifecycle.drain(ctx) }()
			for {
				lifecycle.mu.Lock()
				closing := lifecycle.active != nil && lifecycle.active.draining
				lifecycle.mu.Unlock()
				if closing {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("drain did not close admission")
				default:
					time.Sleep(time.Millisecond)
				}
			}
			for _, path := range []string{tc.path, "/healthz", "/voice"} {
				response := httptest.NewRecorder()
				lifecycle.ServeHTTP(response, httptest.NewRequest(tc.method, path, nil))
				want := http.StatusNotFound
				if path == "/healthz" || path == "/voice" {
					want = http.StatusNoContent
				}
				if response.Code != want {
					t.Fatalf("during drain %s = %d, want %d", path, response.Code, want)
				}
			}
			if released.Load() != 0 {
				t.Fatal("released while request was active")
			}
			close(resume)
			if code := <-finished; code != http.StatusAccepted {
				t.Fatalf("in-flight response = %d", code)
			}
			if err := <-drained; err != nil || released.Load() != 1 {
				t.Fatalf("drain = %v, releases %d", err, released.Load())
			}
			closed := httptest.NewRecorder()
			lifecycle.ServeHTTP(closed, httptest.NewRequest(tc.method, tc.path, nil))
			if closed.Code != http.StatusNotFound {
				t.Fatalf("closed route reopened without a newly prepared owner: %d", closed.Code)
			}
			if !lifecycle.installPrepared(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusCreated)
			}), func() { released.Add(1) }) {
				t.Fatal("fresh prepared Relay refused after drain")
			}
			response := httptest.NewRecorder()
			lifecycle.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
			if response.Code != http.StatusCreated {
				t.Fatalf("reopened Relay = %d", response.Code)
			}
			if err := lifecycle.drain(ctx); err != nil || released.Load() != 2 {
				t.Fatalf("final drain = %v, releases %d", err, released.Load())
			}
		})
	}
}

func TestStandaloneRelayLifecycleTimeoutRetainsClosedLease(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	lifecycle := newRelayLifecycleHTTP(http.NotFoundHandler())
	var released atomic.Int32
	if !lifecycle.installPrepared(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-resume
		w.WriteHeader(http.StatusNoContent)
	}), func() { released.Add(1) }) {
		t.Fatal("initial Relay refused")
	}
	finished := make(chan struct{})
	go func() {
		lifecycle.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, relayMailboxHTTPPath, nil))
		close(finished)
	}()
	<-entered
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := lifecycle.drain(ctx); err == nil {
		t.Fatal("drain completed with in-flight request")
	}
	if lifecycle.installPrepared(http.NotFoundHandler(), func() {}) || released.Load() != 0 {
		t.Fatal("timeout replaced or released the active generation")
	}
	close(resume)
	<-finished
	if err := lifecycle.drain(t.Context()); err != nil || released.Load() != 1 {
		t.Fatalf("drain retry = %v, releases %d", err, released.Load())
	}
}

func TestStandaloneRelayLifecycleReleaseDeadlineRetainsClosedGeneration(t *testing.T) {
	releaseEntered, releaseResume := make(chan struct{}), make(chan struct{})
	lifecycle := newRelayLifecycleHTTP(http.NotFoundHandler())
	var releases atomic.Int32
	if !lifecycle.installPrepared(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}), func() {
		releases.Add(1)
		close(releaseEntered)
		<-releaseResume
	}) {
		t.Fatal("initial Relay refused")
	}
	defer func() {
		select {
		case <-releaseResume:
		default:
			close(releaseResume)
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- lifecycle.drain(ctx) }()
	select {
	case <-releaseEntered:
	case <-time.After(time.Second):
		t.Fatal("release did not start after draining requests")
	}
	cancel()
	select {
	case err := <-finished:
		if err != context.Canceled {
			t.Fatalf("drain = %v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked release outlived drain cancellation")
	}
	response := httptest.NewRecorder()
	lifecycle.ServeHTTP(response, httptest.NewRequest(http.MethodPost, relayMailboxHTTPPath, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("Relay admitted a request during blocked release: %d", response.Code)
	}
	if lifecycle.installPrepared(http.NotFoundHandler(), func() {}) ||
		lifecycle.publishPreparedAtEpoch(lifecycle.epoch, http.NotFoundHandler(), func() {}) {
		t.Fatal("second generation installed before old release completed")
	}
	secondCtx, secondCancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer secondCancel()
	if err := lifecycle.drain(secondCtx); err != context.DeadlineExceeded || releases.Load() != 1 {
		t.Fatalf("concurrent drain = %v, releases = %d", err, releases.Load())
	}
	close(releaseResume)
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatalf("release completion = %v", err)
	}
	if !lifecycle.installPrepared(http.NotFoundHandler(), func() {}) {
		t.Fatal("new generation refused after old release completed")
	}
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestStandaloneRelayLifecycleDoesNotNormalizeMailboxOrDepartureAliases(t *testing.T) {
	var active atomic.Int32
	lifecycle := newRelayLifecycleHTTP(http.NotFoundHandler())
	if !lifecycle.installPrepared(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		active.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}), func() {}) {
		t.Fatal("initial Relay refused")
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/dm/v1/../v1/mailbox"},
		{http.MethodPost, "/api/v3/member/../member/leave"},
		{http.MethodPost, "/api/v3/moderation/member/../member/ban"},
	} {
		request := httptest.NewRequest(tc.method, "/", nil)
		request.URL.Path = tc.path
		response := httptest.NewRecorder()
		lifecycle.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound || active.Load() != 0 {
			t.Fatalf("ambiguous path %q reached Relay: code=%d calls=%d", tc.path, response.Code, active.Load())
		}
	}
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestStandaloneRelayLifecycleDrainFencesPendingPreparation(t *testing.T) {
	lifecycle := newRelayLifecycleHTTP(http.NotFoundHandler())
	lifecycle.mu.Lock()
	epoch := lifecycle.epoch
	lifecycle.preparing = true // An owner is still verifying Host and SQL.
	lifecycle.preparingDone = make(chan struct{})
	lifecycle.mu.Unlock()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := lifecycle.drain(cancelled); err != context.Canceled {
		t.Fatalf("unfinished preparation claimed a completed drain: %v", err)
	}
	if lifecycle.publishPreparedAtEpoch(epoch, http.NotFoundHandler(), func() {}) {
		t.Fatal("pre-drain owner preparation published after drain")
	}
	lifecycle.mu.Lock()
	lifecycle.preparing = false
	close(lifecycle.preparingDone)
	lifecycle.preparingDone = nil
	lifecycle.mu.Unlock()
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	lifecycle.mu.Lock()
	epoch = lifecycle.epoch
	lifecycle.mu.Unlock()
	if !lifecycle.publishPreparedAtEpoch(epoch, http.NotFoundHandler(), func() {}) {
		t.Fatal("fresh post-drain preparation refused")
	}
	if err := lifecycle.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}
