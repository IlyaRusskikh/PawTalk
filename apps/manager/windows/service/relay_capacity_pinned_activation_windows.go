//go:build windows

package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

var errWindowsRelayCapacityPinnedActivation = errors.New("Windows Relay capacity operator activation is unavailable")

type windowsRelayPinnedCommunitySession struct {
	mu                   sync.RWMutex
	observationMu        sync.Mutex
	brokerStatusMu       sync.Mutex
	brokerPending        *windowsRelayV2BrokerStatusPending
	brokerReady          *windowsRelayV2BrokerStatusReady
	eventFenceMu         sync.Mutex
	eventFencePending    *windowsFriendEventFenceLivePending
	resourceMu           sync.Mutex
	resourceOffer        *windowsRelayScopedResourceOffer
	session              *windowsRelayCommunityAuthoritySession
	process              *windowsRelayCommunityProcess
	host                 *windowsRelayHostPipe
	plan                 windowsRelayQualifiedInstalledPlan
	operatorProof        atomic.Pointer[windowsRelayCapacityOperatorProof]
	cutoverCommitted     chan struct{}
	cutoverOnce          sync.Once
	cutoverAttempt       chan struct{}
	cutoverAttemptOnce   sync.Once
	cutoverReadySigned   chan struct{}
	cutoverReadyDone     chan struct{}
	cutoverReadyOnce     sync.Once
	cutoverReadyDoneOnce sync.Once
	cutoverExchangeDone  chan struct{}
	cutoverExchangeOnce  sync.Once
	sessionEnded         chan struct{}
	cutoverWrapper       windows.Handle
	cutoverPID           uint32
}

func (active *windowsRelayPinnedCommunitySession) markCutoverReadySigned() {
	if active != nil && active.cutoverReadySigned != nil {
		active.cutoverReadyOnce.Do(func() { close(active.cutoverReadySigned) })
	}
}

func (active *windowsRelayPinnedCommunitySession) markCutoverAttempt() {
	if active != nil && active.cutoverAttempt != nil {
		active.cutoverAttemptOnce.Do(func() { close(active.cutoverAttempt) })
	}
}

func (active *windowsRelayPinnedCommunitySession) pinCutoverWrapper() error {
	if active == nil {
		return errWindowsRelayCapacityPinnedActivation
	}
	active.mu.Lock()
	defer active.mu.Unlock()
	if active.process == nil || active.process.wrapper == 0 || active.process.wrapperPID == 0 ||
		!active.process.live() {
		return errWindowsRelayCapacityPinnedActivation
	}
	var pinned windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), active.process.wrapper,
		windows.CurrentProcess(), &pinned, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return err
	}
	if actual, err := windows.GetProcessId(pinned); err != nil || actual != active.process.wrapperPID ||
		!windowsRelayMatchesImage(pinned, executable()) {
		_ = windows.CloseHandle(pinned)
		return errWindowsRelayCapacityPinnedActivation
	}
	active.cutoverWrapper = pinned
	active.cutoverPID = active.process.wrapperPID
	return nil
}

func (active *windowsRelayPinnedCommunitySession) closeCutoverWrapper() {
	if active == nil {
		return
	}
	active.mu.Lock()
	defer active.mu.Unlock()
	if active.cutoverWrapper != 0 {
		_ = windows.CloseHandle(active.cutoverWrapper)
		active.cutoverWrapper = 0
	}
}

func (active *windowsRelayPinnedCommunitySession) markCutoverCommitted() {
	if active != nil && active.cutoverCommitted != nil {
		active.cutoverOnce.Do(func() { close(active.cutoverCommitted) })
	}
}

func (active *windowsRelayPinnedCommunitySession) markCutoverExchangeDone() {
	if active != nil && active.cutoverReadyDone != nil {
		select {
		case <-active.cutoverReadySigned:
			active.cutoverReadyDoneOnce.Do(func() { close(active.cutoverReadyDone) })
		default:
		}
	}
	if active != nil && active.cutoverExchangeDone != nil {
		select {
		case <-active.cutoverAttempt:
		default:
			return
		}
		active.cutoverExchangeOnce.Do(func() { close(active.cutoverExchangeDone) })
	}
}

type windowsRelayCapacityOperatorProof struct {
	plan         windowsRelayQualifiedInstalledPlan
	intentDigest string
	operationID  string
	f            windowsRelaySchemaObservation
	policyDigest string
}

func (active *windowsRelayPinnedCommunitySession) live() bool {
	if active == nil {
		return false
	}
	active.mu.RLock()
	defer active.mu.RUnlock()
	return active.process != nil && active.process.live()
}

func (owner *windowsRelayResidentOwner) publishPinnedCommunitySession(active *windowsRelayPinnedCommunitySession) bool {
	if owner == nil || active == nil || active.session == nil || !active.live() {
		return false
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closing || owner.community != nil || owner.life.Err() != nil {
		return false
	}
	owner.community = active
	owner.communityCurrent.Store(active)
	return true
}

func (owner *windowsRelayResidentOwner) clearPinnedCommunitySession(active *windowsRelayPinnedCommunitySession) {
	if owner != nil {
		owner.mu.Lock()
		if owner.community == active {
			owner.community = nil
			owner.communityCurrent.CompareAndSwap(active, nil)
		}
		owner.mu.Unlock()
	}
}

type windowsRelayFreshPinnedObservation struct {
	active   *windowsRelayPinnedCommunitySession
	snapshot *windowsRelayCapacitySignedSnapshot
	policy   *windowsRelayCapacityPolicySnapshot
}

// The start sequence is captured after the administrator arrives at the
// resident. A prior RAM snapshot, even from the same process, is insufficient.
func (owner *windowsRelayResidentOwner) awaitFreshLegacyCapacityObservation(ctx context.Context,
	expected windowsRelayWorkerBinding) (windowsRelayFreshPinnedObservation, error) {
	return owner.awaitFreshPinnedCapacityObservation(ctx, expected, false)
}

func (owner *windowsRelayResidentOwner) awaitFreshPinnedCapacityObservation(ctx context.Context,
	expected windowsRelayWorkerBinding, native bool) (windowsRelayFreshPinnedObservation, error) {
	return owner.awaitFreshPinnedCapacityObservationState(ctx, expected, native, "ABSENT")
}

// Rebound freezes the exact post-request witness while Host writes its
// one-use intent. Ordinary polling receives a closed-only busy response until
// the caller clears schemaInFlight.
func (owner *windowsRelayResidentOwner) claimFreshPinnedCapacityObservation(ctx context.Context,
	expected windowsRelayWorkerBinding) (windowsRelayFreshPinnedObservation, error) {
	return owner.awaitFreshPinnedCapacityObservationStateClaim(ctx, expected, true, "ABSENT", true)
}

func (owner *windowsRelayResidentOwner) awaitFreshPinnedCapacityObservationState(ctx context.Context,
	expected windowsRelayWorkerBinding, native bool, state string) (windowsRelayFreshPinnedObservation, error) {
	return owner.awaitFreshPinnedCapacityObservationStateClaim(ctx, expected, native, state, false)
}

func (owner *windowsRelayResidentOwner) awaitFreshPinnedCapacityObservationStateClaim(ctx context.Context,
	expected windowsRelayWorkerBinding, native bool, state string, claim bool) (windowsRelayFreshPinnedObservation, error) {
	denied := windowsRelayFreshPinnedObservation{}
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return denied, errWindowsRelayCapacityPinnedActivation
	}
	owner.mu.Lock()
	active := owner.community
	available := !owner.closing && active != nil && active.plan.native == native &&
		active.plan.binding == expected && active.live()
	owner.mu.Unlock()
	if !available {
		return denied, errWindowsRelayCapacityPinnedActivation
	}
	session := active.session
	session.mu.Lock()
	startSequence := session.capacitySequence
	startedAt := time.Now()
	changed := session.capacityChanged
	session.mu.Unlock()
	for changed != nil && ctx.Err() == nil && active.live() {
		select {
		case <-ctx.Done():
			return denied, errWindowsRelayCapacityPinnedActivation
		case <-changed:
		}
		session.mu.Lock()
		sequence, seenAt := session.capacitySequence, session.capacitySeenAt
		changed = session.capacityChanged
		witness := session.capacityWitness.Load()
		var snapshot *windowsRelayCapacitySignedSnapshot
		var policy *windowsRelayCapacityPolicySnapshot
		if witness != nil {
			snapshot, policy = witness.snapshot, witness.policy
		}
		session.mu.Unlock()
		if sequence <= startSequence || seenAt.Before(startedAt) {
			continue
		}
		owner.mu.Lock()
		stillCurrent := !owner.closing && owner.community == active
		owner.mu.Unlock()
		if snapshot == nil || snapshot.sequence != sequence || snapshot.seenAt != seenAt ||
			snapshot.f.state != state || !stillCurrent || !active.live() ||
			time.Since(seenAt) > 5*time.Second || ctx.Err() != nil {
			return denied, errWindowsRelayCapacityPinnedActivation
		}
		// A periodic F may finish just after the request while its preceding
		// policy proof predates the request. Wait for the next complete pair.
		if policy != nil && policy.seenAt.Before(startedAt) {
			continue
		}
		if policy != nil && (policy.seenAt.After(seenAt) ||
			time.Since(policy.seenAt) > 5*time.Second || policy.f.revision != snapshot.f.revision ||
			policy.f.operation != snapshot.f.operation || policy.f.digest != snapshot.f.digest) {
			return denied, errWindowsRelayCapacityPinnedActivation
		}
		if claim {
			session.mu.Lock()
			current := session.capacityWitness.Load() == witness &&
				session.capacitySequence == sequence && session.capacityNonce == "" &&
				session.capacitySnapshot.Load() == snapshot && session.policySnapshot.Load() == policy &&
				!session.schemaInFlight && session.issued && active.live()
			if current {
				session.schemaInFlight = true
			} else {
				changed = session.capacityChanged
			}
			session.mu.Unlock()
			if !current {
				continue
			}
		}
		return windowsRelayFreshPinnedObservation{active, snapshot, policy}, nil
	}
	return denied, errWindowsRelayCapacityPinnedActivation
}
