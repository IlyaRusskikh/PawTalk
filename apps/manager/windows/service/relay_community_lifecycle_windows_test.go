package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestWindowsRelayCommunityHostAttemptsRetryAfterExit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls, active, overlap atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWindowsRelayCommunityHostAttempts(ctx, time.Millisecond, func(context.Context) {
			if active.Add(1) != 1 {
				overlap.Add(1)
			}
			if calls.Add(1) == 3 {
				cancel()
			}
			active.Add(-1)
		})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Community Host observer did not stop")
	}
	if calls.Load() != 3 || overlap.Load() != 0 {
		t.Fatalf("attempts=%d overlap=%d", calls.Load(), overlap.Load())
	}
}

func TestWindowsRelayCommunityHostAttemptsStopsDuringSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		runWindowsRelayCommunityHostAttempts(ctx, time.Millisecond, func(ctx context.Context) {
			close(entered)
			<-ctx.Done()
		})
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("Community Host observer did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Community Host observer remained active after shutdown")
	}
}
