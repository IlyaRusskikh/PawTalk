package main

import (
	"context"
	"net/http"
	"sync"
)

// relayLifecycleHTTP keeps Relay requests and Community departures using the
// Relay gate on one lease. Ordinary Community traffic never holds that lease.
// A later Host-managed restart can drain the lease without stopping the shared
// listener or the Community workers.
type relayLifecycleHTTP struct {
	mu            sync.Mutex
	community     http.Handler
	active        *relayLifecycleInstance
	preparing     bool
	preparingDone chan struct{}
	epoch         uint64
}

type relayLifecycleInstance struct {
	handler   http.Handler
	release   func()
	inFlight  int
	draining  bool
	releasing bool
	drained   chan struct{}
	released  chan struct{}
}

func newRelayLifecycleHTTP(community http.Handler) *relayLifecycleHTTP {
	return &relayLifecycleHTTP{community: community}
}

func relayLifecycleBoundRequest(r *http.Request) bool {
	// Match the exact path presented to the existing protected router. Its
	// namespace helpers already catch their own aliases before Community's
	// ServeMux can normalize them; never invent a different route here.
	name := r.URL.Path
	if relayCapabilityHTTPNamespace(name) || name == relayMailboxHTTPPath || name == relayInvitationUsePath ||
		relayEnrollmentHTTPNamespace(name) || relayOperatorHTTPNamespace(name) {
		return true
	}
	if r.Method != http.MethodPost {
		return false
	}
	switch name {
	case "/api/v3/member/leave", "/api/v3/moderation/member/kick", "/api/v3/moderation/member/ban":
		return true
	default:
		return false
	}
}

func (l *relayLifecycleHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !relayLifecycleBoundRequest(r) {
		l.community.ServeHTTP(w, r)
		return
	}
	l.mu.Lock()
	instance := l.active
	if instance == nil || instance.draining {
		l.mu.Unlock()
		l.community.ServeHTTP(w, r)
		return
	}
	instance.inFlight++
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		instance.inFlight--
		if instance.draining && instance.inFlight == 0 {
			close(instance.drained)
		}
		l.mu.Unlock()
	}()
	instance.handler.ServeHTTP(w, r)
}

// installPrepared is called only after the qualified owner has verified the
// current Host and SQL head and constructed a handler sharing the writer.
func (l *relayLifecycleHTTP) installPrepared(handler http.Handler, release func()) bool {
	if handler == nil || release == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active != nil {
		return false
	}
	l.active = &relayLifecycleInstance{handler: handler, release: release, drained: make(chan struct{}), released: make(chan struct{})}
	return true
}

func (l *relayLifecycleHTTP) publishPreparedAtEpoch(epoch uint64, handler http.Handler, release func()) bool {
	if handler == nil || release == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.epoch != epoch || l.active != nil {
		return false
	}
	l.active = &relayLifecycleInstance{handler: handler, release: release, drained: make(chan struct{}), released: make(chan struct{})}
	return true
}

// Reopen has no HTTP/CLI caller: a future Host-controlled restart must use
// this path after drain, so the owner rechecks the live Host and SQL head and
// constructs a new generation before any route is published.
func (l *relayLifecycleHTTP) reopenQualified(ctx context.Context, runtime *protectedRuntime, roomDir string,
	owner standaloneRelayOwner) error {
	if l == nil || runtime == nil || owner == nil {
		return errRelayHostObservationDenied
	}
	// Avoid an owner side effect if the previous generation is still active or
	// draining. installPrepared repeats this check after owner verification.
	l.mu.Lock()
	busy := l.active != nil || l.preparing
	epoch := l.epoch
	if !busy {
		l.preparing = true
		l.preparingDone = make(chan struct{})
	}
	l.mu.Unlock()
	if busy {
		return errRelayHostObservationDenied
	}
	defer func() {
		l.mu.Lock()
		l.preparing = false
		close(l.preparingDone)
		l.preparingDone = nil
		l.mu.Unlock()
	}()
	relay, release, err := prepareStandaloneRelayForOwner(ctx, runtime.store, roomDir, owner)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || !l.publishPreparedAtEpoch(epoch,
		protectedStandaloneHTTPHandlerWithCommunity(runtime, l.community, relay), release) {
		release()
		return errRelayHostObservationDenied
	}
	return nil
}

// drain closes admission before waiting; a timeout leaves the old instance
// closed and retained, so it cannot be replaced or released under a request.
func (l *relayLifecycleHTTP) drain(ctx context.Context) error {
	l.mu.Lock()
	// Fence a preparation already in progress, even if no generation has
	// reached the HTTP router yet. It may finish, but cannot publish.
	l.epoch++
	instance := l.active
	preparingDone := l.preparingDone
	if instance == nil {
		l.mu.Unlock()
		return waitRelayPreparation(ctx, preparingDone)
	}
	if !instance.draining {
		instance.draining = true
		if instance.inFlight == 0 {
			close(instance.drained)
		}
	}
	l.mu.Unlock()
	select {
	case <-instance.drained:
	case <-ctx.Done():
		return ctx.Err()
	}
	l.mu.Lock()
	if instance.releasing {
		released := instance.released
		l.mu.Unlock()
		select {
		case <-released:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	instance.releasing = true
	l.mu.Unlock()
	// Resource release can wait for an embedded broker shutdown. Keep this
	// generation closed and installed until release really completes; a caller's
	// deadline must not make a new generation eligible in the meantime.
	go func() {
		instance.release()
		l.mu.Lock()
		if l.active == instance {
			l.active = nil
		}
		close(instance.released)
		l.mu.Unlock()
	}()
	select {
	case <-instance.released:
		return waitRelayPreparation(ctx, preparingDone)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func waitRelayPreparation(ctx context.Context, done <-chan struct{}) error {
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
