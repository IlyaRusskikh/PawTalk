package main

import (
	"errors"
	"sync"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const relayOperationsWindowMS = int64(time.Minute / time.Millisecond)
const relayOperationsOffer byte = 3

type relayOperationEvent uint8

const (
	relayOperationStarted relayOperationEvent = iota
	relayOperationMaintenanceFailure
	relayOperationAuthorityUncertain
	relayOperationQuotaDenied
	relayOperationAuthDenied
	relayOperationAuthRateDenied
	relayOperationRequestRateDenied
	relayOperationBusy
	relayOperationGrantIssued
	relayOperationGrantRevoked
	relayOperationIngressConstrained
	relayOperationIngressRecovered
	relayOperationEventCount
)

var relayOperationNames = [relayOperationEventCount]string{
	relayOperationStarted:            "started",
	relayOperationMaintenanceFailure: "maintenanceFailure",
	relayOperationAuthorityUncertain: "authorityUncertain",
	relayOperationQuotaDenied:        "quotaDenied",
	relayOperationAuthDenied:         "authDenied",
	relayOperationAuthRateDenied:     "authRateDenied",
	relayOperationRequestRateDenied:  "requestRateDenied",
	relayOperationBusy:               "busy",
	relayOperationGrantIssued:        "grantIssued",
	relayOperationGrantRevoked:       "grantRevoked",
	relayOperationIngressConstrained: "ingressConstrained",
	relayOperationIngressRecovered:   "ingressRecovered",
}

type relayOperations struct {
	mu      sync.Mutex
	started int64
	last    int64
	windows [2]relayOperationCounts
}

type relayOperationCounts struct {
	startMS int64
	partial bool
	counts  [relayOperationEventCount]int64
}

type relayOperationsWindow struct {
	StartMS int64            `json:"startMs"`
	Partial bool             `json:"partial"`
	Counts  map[string]int64 `json:"counts"`
}

type relayOperationsSnapshot struct {
	Version                   int                           `json:"version"`
	ObservedAtMS              int64                         `json:"observedAtMs"`
	CoverageStartedAtMS       int64                         `json:"coverageStartedAtMs"`
	EarlierWindowsUnavailable bool                          `json:"earlierWindowsUnavailable"`
	Windows                   []relayOperationsWindow       `json:"windows"`
	Metrics                   map[string]relayRuntimeMetric `json:"metrics"`
}

func newRelayOperations(now time.Time) *relayOperations {
	ms := now.UnixMilli()
	if ms < relayOperationsWindowMS || ms > relayHostSafeInteger {
		return nil
	}
	return &relayOperations{started: ms, last: ms}
}

func (events *relayOperations) advance(ms int64) bool {
	if ms < events.last || ms > relayHostSafeInteger {
		// Keep the clock floor and disclose lost observations for the window.
		events.windows[1].partial = true
		return false
	}
	events.last = ms
	start := ms - ms%relayOperationsWindowMS
	if events.windows[1].startMS == start {
		return true
	}
	prior := start - relayOperationsWindowMS
	if events.windows[1].startMS == prior {
		events.windows[0] = events.windows[1]
	} else {
		events.windows[0] = relayOperationCounts{}
	}
	events.windows[1] = relayOperationCounts{startMS: start}
	return true
}

func (events *relayOperations) record(clock func() time.Time, event relayOperationEvent, amount int64) {
	if events == nil || event >= relayOperationEventCount || amount <= 0 {
		return
	}
	events.mu.Lock()
	defer events.mu.Unlock()
	if !events.advance(clock().UnixMilli()) {
		return
	}
	window := &events.windows[1]
	if amount > relayHostSafeInteger-window.counts[event] {
		window.counts[event] = relayHostSafeInteger
		window.partial = true
		return
	}
	window.counts[event] += amount
}

func (events *relayOperations) snapshot(clock func() time.Time, status relayRuntimeStatus) (relayOperationsSnapshot, bool) {
	if events == nil || !events.mu.TryLock() {
		return relayOperationsSnapshot{}, false
	}
	now := clock().UnixMilli()
	valid := events.advance(now)
	started, windows := events.started, events.windows
	events.mu.Unlock()
	if !valid || now < status.ObservedAtMS {
		return relayOperationsSnapshot{}, false
	}
	snapshot := relayOperationsSnapshot{Version: 1, ObservedAtMS: now, CoverageStartedAtMS: started,
		Windows: make([]relayOperationsWindow, 0, len(windows)), Metrics: status.Metrics}
	for i, window := range windows {
		if window.startMS < started-started%relayOperationsWindowMS {
			continue
		}
		counts := make(map[string]int64)
		for event, amount := range window.counts {
			if amount != 0 {
				counts[relayOperationNames[event]] = amount
			}
		}
		snapshot.Windows = append(snapshot.Windows, relayOperationsWindow{StartMS: window.startMS,
			Partial: i == len(windows)-1 || window.partial || window.startMS < started, Counts: counts})
	}
	snapshot.EarlierWindowsUnavailable = snapshot.Windows[0].StartMS > started-started%relayOperationsWindowMS
	return snapshot, true
}

func (gate *relayAuthorityGate) recordOperation(event relayOperationEvent, amount int64) {
	if gate != nil {
		gate.operations.record(gate.clock, event, amount)
	}
}

func (gate *relayAuthorityGate) recordOperationError(err error, authenticating bool) {
	switch {
	case errors.Is(err, errRelayRequestRate):
		if authenticating {
			gate.recordOperation(relayOperationAuthRateDenied, 1)
		} else {
			gate.recordOperation(relayOperationRequestRateDenied, 1)
		}
	case errors.Is(err, errRelaySessionCapacity):
		gate.recordOperation(relayOperationBusy, 1)
	case errors.Is(err, errRelayEnrollmentCapacity), errors.Is(err, relaypolicy.ErrProfileLimit),
		errors.Is(err, relaypolicy.ErrExternalLimit), errors.Is(err, relaypolicy.ErrProfileGrantLimit),
		errors.Is(err, relaypolicy.ErrIssuerGrantLimit), errors.Is(err, relaypolicy.ErrStoredGrantLimit),
		errors.Is(err, relaypolicy.ErrDeviceMailboxFull),
		errors.Is(err, relaypolicy.ErrAttachmentFull), errors.Is(err, relaypolicy.ErrFriendRequestQueueFull),
		errors.Is(err, relaypolicy.ErrFriendCodeCapacity), errors.Is(err, relaypolicy.ErrSignalPreKeyCapacity):
		gate.recordOperation(relayOperationQuotaDenied, 1)
	case authenticating && (errors.Is(err, errRelaySessionDenied) || errors.Is(err, errRelayEnrollmentDenied)):
		gate.recordOperation(relayOperationAuthDenied, 1)
	}
}
