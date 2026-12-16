package main

import (
	"context"
	"errors"
	"testing"
)

func TestRelayCheckpointPauseTokenRejectsForeignAndLostCapture(t *testing.T) {
	fixture, mailbox, broker, request, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	var saved func() error
	fence := fixture.gate.runtime.store.relayEffectFence()
	_, err := mailbox.captureAggregateRelayCheckpoint(t.Context(), staging, request, 1024,
		func(_ context.Context, receipt relayAggregateCheckpoint, requireCurrent func() error) error {
			if receipt.Binding != request.Binding || requireCurrent() != nil {
				t.Fatal("checkpoint token did not bind the exact live runtime")
			}
			saved = requireCurrent
			if fence.TryLock() {
				fence.Unlock()
				t.Fatal("concurrent resume or authority transition acquired the checkpoint fence")
			}
			return nil
		})
	if err != nil || saved == nil {
		t.Fatalf("final checkpoint did not reach its held callback: %v", err)
	}
	if !errors.Is(saved(), errRelayHostObservationDenied) {
		t.Fatal("released checkpoint token remained usable")
	}
	if !fence.TryLock() {
		t.Fatal("completed checkpoint did not release the room effect fence")
	}
	fence.Unlock()

	token := &relayCheckpointPauseToken{binding: request.Binding,
		current: func() error { return nil }}
	token.active.Store(true)
	foreign := request.Binding
	foreign.RuntimeID = "0" + foreign.RuntimeID[1:]
	if foreign == request.Binding {
		foreign.RuntimeID = "1" + foreign.RuntimeID[1:]
	}
	if !errors.Is(token.require(foreign), errRelayHostObservationDenied) {
		t.Fatal("checkpoint token accepted another runtime")
	}
	token.current = func() error { return errRelayHostObservationDenied }
	if !errors.Is(token.require(request.Binding), errRelayHostObservationDenied) {
		t.Fatal("checkpoint token survived loss of underlying authority")
	}
}

func TestRelayCheckpointRejectsResumeBeforeCaptureFence(t *testing.T) {
	fixture, mailbox, broker, request, staging := testRelayAggregateCheckpoint(t)
	mailbox.broker = &testFinalAggregateRelayBroker{testAggregateRelayBroker: broker}
	control := &relayIngressPausePolicy{}
	fixture.gate.intakeControl = control
	// An outer check could have seen true before a resume acquired the fence.
	// Once capture owns that fence it must read the actual current mode again.
	fixture.gate.pausedIngress = nil
	called := false
	_, err := mailbox.captureAggregateRelayCheckpoint(t.Context(), staging, request, 1024,
		func(context.Context, relayAggregateCheckpoint, func() error) error {
			called = true
			return nil
		})
	if !errors.Is(err, errRelayAggregateCheckpointInvalid) || called || len(broker.trace) != 0 {
		t.Fatalf("resumed ingress reached checkpoint snapshot: err=%v called=%t trace=%v", err, called, broker.trace)
	}
}
