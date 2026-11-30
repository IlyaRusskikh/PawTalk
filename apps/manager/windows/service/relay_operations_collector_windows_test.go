package main

import (
	"context"
	"testing"
	"time"
)

func TestWindowsRelayOperationsCollectorSkipsInactiveAndBusyRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	persist := func(context.Context, []byte) error {
		t.Error("collector attempted to persist an unavailable observation")
		return nil
	}
	owner := windowsRelayResidentOwner{life: ctx}
	owner.collectOperationsOnce(ctx, persist)
	owner.run = &windowsRelayResidentRun{launch: &windowsRelayManagedLaunch{life: ctx, done: make(chan struct{})}}
	owner.collectOperationsOnce(ctx, persist)
	owner.run.launch.status = make(chan windowsRelayRuntimeStatusRequest)
	owner.collectOperationsOnce(ctx, persist) // No receiver until the qualified runtime becomes idle.
	if ctx.Err() != nil {
		t.Fatal("collector waited for a busy runtime")
	}
}

func TestWindowsRelayOperationsCollectorRejectsReplacedOrUnsupportedRun(t *testing.T) {
	for _, mode := range []string{"replaced", "unsupported"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			status := make(chan windowsRelayRuntimeStatusRequest)
			run := &windowsRelayResidentRun{launch: &windowsRelayManagedLaunch{life: ctx, done: make(chan struct{}), status: status}}
			owner := windowsRelayResidentOwner{life: ctx, run: run}
			answered := make(chan struct{})
			go func() {
				select {
				case request := <-status:
					if request.observation != windowsRelayOperationsObservation {
						t.Error("collector requested ordinary status")
					}
					if mode == "replaced" {
						owner.mu.Lock()
						owner.run = nil
						owner.mu.Unlock()
						request.reply <- []byte("old observation")
					} else {
						request.reply <- nil
					}
					close(answered)
				case <-ctx.Done():
				}
			}()
			owner.collectOperations(ctx, 10*time.Millisecond, func(context.Context, []byte) error {
				t.Error("collector attempted to persist a retired or unsupported observation")
				cancel()
				return nil
			})
			select {
			case <-answered:
			default:
				t.Fatal("collector never queried the old fixture run")
			}
		})
	}
}

func TestWindowsRelayOperationsCollectorCancelsPersistenceOnStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	life, stop := context.WithCancelCause(ctx)
	status := make(chan windowsRelayRuntimeStatusRequest)
	launch := &windowsRelayManagedLaunch{life: life, cancel: stop, done: make(chan struct{}), status: status}
	owner := windowsRelayResidentOwner{life: ctx, run: &windowsRelayResidentRun{launch: launch}}
	go func() {
		select {
		case request := <-status:
			request.reply <- []byte("current observation")
		case <-ctx.Done():
		}
	}()
	started, cancelled, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		owner.collectOperations(ctx, 10*time.Millisecond, func(ctx context.Context, _ []byte) error {
			close(started)
			<-ctx.Done()
			close(cancelled)
			return ctx.Err()
		})
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("collector did not reach the active writer")
	}
	if owner.beginShutdown() != launch {
		t.Fatal("owner lost the exact managed run during an observation")
	}
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("stopping Relay did not cancel its diagnostic persistence")
	}
}
