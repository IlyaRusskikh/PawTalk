//go:build windows

package main

import (
	"context"
	"errors"
	"time"
)

var errWindowsRelayCapacityPinnedActivation = errors.New("Windows Relay capacity operator activation is unavailable")

type windowsRelayPinnedCommunitySession struct {
	session *windowsRelayCommunityAuthoritySession
	process *windowsRelayCommunityProcess
	plan    windowsRelayQualifiedInstalledPlan
}

func (owner *windowsRelayResidentOwner) publishPinnedCommunitySession(active *windowsRelayPinnedCommunitySession) bool {
	if owner == nil || active == nil || active.session == nil || active.process == nil || !active.process.live() {
		return false
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closing || owner.community != nil || owner.life.Err() != nil {
		return false
	}
	owner.community = active
	return true
}

func (owner *windowsRelayResidentOwner) clearPinnedCommunitySession(active *windowsRelayPinnedCommunitySession) {
	if owner != nil {
		owner.mu.Lock()
		if owner.community == active {
			owner.community = nil
		}
		owner.mu.Unlock()
	}
}

type windowsRelayFreshPinnedObservation struct {
	active   *windowsRelayPinnedCommunitySession
	snapshot *windowsRelayCapacitySignedSnapshot
}

// The start sequence is captured after the administrator arrives at the
// resident. A prior RAM snapshot, even from the same process, is insufficient.
func (owner *windowsRelayResidentOwner) awaitFreshLegacyCapacityObservation(ctx context.Context,
	expected windowsRelayWorkerBinding) (windowsRelayFreshPinnedObservation, error) {
	denied := windowsRelayFreshPinnedObservation{}
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return denied, errWindowsRelayCapacityPinnedActivation
	}
	owner.mu.Lock()
	active := owner.community
	available := !owner.closing && active != nil && !active.plan.native &&
		active.plan.binding == expected && active.process.live()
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
	for changed != nil && ctx.Err() == nil && active.process.live() {
		select {
		case <-ctx.Done():
			return denied, errWindowsRelayCapacityPinnedActivation
		case <-changed:
		}
		session.mu.Lock()
		sequence, seenAt := session.capacitySequence, session.capacitySeenAt
		changed = session.capacityChanged
		snapshot := session.capacitySnapshot.Load()
		session.mu.Unlock()
		if sequence <= startSequence || seenAt.Before(startedAt) {
			continue
		}
		owner.mu.Lock()
		stillCurrent := !owner.closing && owner.community == active
		owner.mu.Unlock()
		if snapshot == nil || snapshot.sequence != sequence || snapshot.seenAt != seenAt ||
			snapshot.f.state != "ABSENT" || !stillCurrent || !active.process.live() ||
			time.Since(seenAt) > 5*time.Second || ctx.Err() != nil {
			return denied, errWindowsRelayCapacityPinnedActivation
		}
		return windowsRelayFreshPinnedObservation{active, snapshot}, nil
	}
	return denied, errWindowsRelayCapacityPinnedActivation
}
