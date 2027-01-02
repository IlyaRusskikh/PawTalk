package main

import (
	"context"
	"fmt"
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
	// Managed mode is enabled only by a separately qualified process-scoped
	// Host channel. The ordinary startup path retains its existing behavior.
	managed              bool
	managedClosed        bool
	managedDraining      bool
	managedRevision      uint64
	managedOperation     string
	managedCommandDigest string
	managedAction        string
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

func newManagedRelayLifecycleHTTP(community http.Handler) *relayLifecycleHTTP {
	return &relayLifecycleHTTP{community: community, managed: true, managedClosed: true}
}

func relayLifecycleBoundRequest(r *http.Request) bool {
	// Match the exact path presented to the existing protected router. Its
	// namespace helpers already catch their own aliases before Community's
	// ServeMux can normalize them; never invent a different route here.
	name := r.URL.Path
	if relayLifecycleRelayOnlyRequest(name) {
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

func relayLifecycleRelayOnlyRequest(name string) bool {
	return relayCapabilityHTTPNamespace(name) || name == relayMailboxHTTPPath || name == relayTypingHTTPPath || name == relayInvitationUsePath ||
		relayEnrollmentHTTPNamespace(name) || relayOperatorHTTPNamespace(name)
}

func (l *relayLifecycleHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !relayLifecycleBoundRequest(r) {
		l.community.ServeHTTP(w, r)
		return
	}
	l.mu.Lock()
	instance := l.active
	if instance == nil || instance.draining || l.managed && l.managedClosed {
		closedRelay := l.managed && relayLifecycleRelayOnlyRequest(r.URL.Path)
		l.mu.Unlock()
		if closedRelay {
			http.Error(w, "relay unavailable", http.StatusServiceUnavailable)
			return
		}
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
	if l.active != nil || l.managed {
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
	if l.epoch != epoch || l.active != nil || l.managed && (!l.preparing || !l.managedClosed || l.managedAction != "OPEN") {
		return false
	}
	l.active = &relayLifecycleInstance{handler: handler, release: release, drained: make(chan struct{}), released: make(chan struct{})}
	if l.managed {
		l.managedClosed = false
	}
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
	busy := l.managed || l.active != nil || l.preparing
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

// drainManaged is called only after the process-scoped Host command has been
// authenticated and ordered. A timeout retains the closed latch and the old
// owner; a retry of the same command can finish the drain.
func (l *relayLifecycleHTTP) drainManaged(ctx context.Context, revision uint64, operation, commandDigest string) error {
	if l == nil || revision == 0 || revision > relayHostSafeInteger ||
		!validHexID(operation, 64) || operation == relayCapacityZeroDigest ||
		!validHexID(commandDigest, 64) || commandDigest == relayCapacityZeroDigest || ctx.Err() != nil {
		return errRelayHostObservationDenied
	}
	l.mu.Lock()
	if !l.managed || revision < l.managedRevision ||
		revision == l.managedRevision && (l.managedAction != "DRAIN" || l.managedOperation != operation || l.managedCommandDigest != commandDigest) ||
		revision > l.managedRevision && l.managedDraining {
		l.mu.Unlock()
		return errRelayHostObservationDenied
	}
	if revision > l.managedRevision {
		l.managedRevision, l.managedOperation, l.managedAction = revision, operation, "DRAIN"
		l.managedCommandDigest = commandDigest
	}
	l.managedClosed = true
	l.managedDraining = true
	l.mu.Unlock()
	err := l.drain(ctx)
	if err == nil {
		l.mu.Lock()
		if l.managedRevision == revision && l.managedOperation == operation && l.managedAction == "DRAIN" {
			l.managedDraining = false
		}
		l.mu.Unlock()
	}
	return err
}

// openManagedQualified requires a newer Host command after a completed drain.
// The caller must verify the command's Host authority and capacity proof before
// calling this method. After owner preparation, persistProjection must commit
// the exact qualified S row before the new Relay routes become visible.
func (l *relayLifecycleHTTP) openManagedQualified(ctx context.Context, runtime *protectedRuntime, roomDir string,
	owner standaloneRelayOwner, revision uint64, operation, commandDigest string,
	persistProjection func(context.Context) error) error {
	if l == nil || revision == 0 || revision > relayHostSafeInteger ||
		!validHexID(operation, 64) || operation == relayCapacityZeroDigest ||
		!validHexID(commandDigest, 64) || commandDigest == relayCapacityZeroDigest ||
		persistProjection == nil || ctx.Err() != nil {
		return errRelayHostObservationDenied
	}
	l.mu.Lock()
	if !l.managed || l.managedDraining || revision < l.managedRevision ||
		revision == l.managedRevision &&
			((l.managedAction != "OPEN" && l.managedAction != "REFRESH") ||
				l.managedOperation != operation || l.managedCommandDigest != commandDigest) ||
		revision > l.managedRevision && !l.managedClosed {
		l.mu.Unlock()
		return errRelayHostObservationDenied
	}
	if revision == l.managedRevision && l.active != nil && !l.managedClosed {
		l.mu.Unlock()
		return nil
	}
	if l.preparing && revision == l.managedRevision && l.managedOperation == operation && l.managedAction == "OPEN" {
		done := l.preparingDone
		l.mu.Unlock()
		if err := waitRelayPreparation(ctx, done); err != nil {
			return err
		}
		l.mu.Lock()
		opened := l.active != nil && !l.managedClosed && l.managedRevision == revision && l.managedOperation == operation
		l.mu.Unlock()
		if opened {
			return nil
		}
		return errRelayHostObservationDenied
	}
	if l.active != nil || l.preparing || runtime == nil || owner == nil {
		l.mu.Unlock()
		return errRelayHostObservationDenied
	}
	l.managedRevision, l.managedOperation, l.managedAction = revision, operation, "OPEN"
	l.managedCommandDigest = commandDigest
	epoch := l.epoch
	l.preparing = true
	l.preparingDone = make(chan struct{})
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.preparing = false
		close(l.preparingDone)
		l.preparingDone = nil
		l.mu.Unlock()
	}()
	relay, release, err := prepareStandaloneRelayForOwner(ctx, runtime.store, roomDir, owner)
	if err != nil {
		return fmt.Errorf("CAPACITY_OWNER_PREPARE: %w", err)
	}
	if err := persistProjection(ctx); err != nil {
		release()
		return fmt.Errorf("CAPACITY_OWNER_PERSIST: %w", err)
	}
	if ctx.Err() != nil || !l.publishPreparedAtEpoch(epoch,
		protectedStandaloneHTTPHandlerWithCommunity(runtime, l.community, relay), release) {
		release()
		return fmt.Errorf("CAPACITY_OWNER_PUBLISH: %w", errRelayHostObservationDenied)
	}
	return nil
}

// drain closes admission before waiting; a timeout leaves the old instance
// closed and retained, so it cannot be replaced or released under a request.
func (l *relayLifecycleHTTP) drain(ctx context.Context) error {
	l.mu.Lock()
	if l.managed {
		l.managedClosed = true
		if l.managedAction != "DRAIN" {
			l.managedAction = "CLOSED"
		}
	}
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

// A Host authority transition closes admission synchronously without waiting
// for the request that initiated it to finish. The capacity driver later
// drains that in-flight request and obtains a new Host-confirmed OPEN.
func (l *relayLifecycleHTTP) closeManagedAdmissionForAuthorityTransition() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.managed {
		l.managedClosed = true
		l.epoch++
	}
}

// A transient Host policy or observation refresh closes the Relay without
// retiring the exact confirmed command. Retained accepted activity may reach
// this call after an earlier drain already set CLOSED; other CLOSED states
// remain terminal. Reopening still requires fresh Host proof and matching F/S/C.
func (l *relayLifecycleHTTP) pauseManagedForHostRefresh(ctx context.Context, retainedActivity bool) error {
	l.mu.Lock()
	action := l.managedAction
	l.mu.Unlock()
	if action != "OPEN" && action != "REFRESH" && action != "DRAIN" &&
		!(retainedActivity && action == "CLOSED") {
		return errRelayHostObservationDenied
	}
	if err := l.drain(ctx); err != nil {
		return err
	}
	if action == "DRAIN" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.managed || l.active != nil || l.managedDraining || l.managedAction != "CLOSED" {
		return errRelayHostObservationDenied
	}
	l.managedAction = "REFRESH"
	return nil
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
