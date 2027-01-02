package main

import "sync"

// A process-local assertion of the registered writer guard. Host records and
// read-only SQLite snapshots alone cannot prove this handler is still active.
type communityDisclosureGuardProbe struct {
	mu        sync.Mutex
	guard     *communityDisclosureLedgerGuard
	instance  string
	runtimeID string
	live      func() bool
	// The managed Linux owner closes its old OPEN before a guarded F change.
	// Ordinary and Windows owners leave this nil.
	closeCapacityAdmission func()
}

func (probe *communityDisclosureGuardProbe) enable(guard *communityDisclosureLedgerGuard, runtimeID string) bool {
	if probe == nil || guard == nil || !validHexID(runtimeID, 32) {
		return false
	}
	instance, err := randomHex(32)
	if err != nil {
		return false
	}
	probe.mu.Lock()
	defer probe.mu.Unlock()
	if probe.guard != nil || probe.live == nil {
		return false
	}
	if !guard.mu.TryLock() {
		return false
	}
	allowed := !guard.dirty && guard.expected.valid()
	guard.mu.Unlock()
	if !allowed {
		return false
	}
	probe.guard, probe.instance, probe.runtimeID = guard, instance, runtimeID
	return true
}

func (probe *communityDisclosureGuardProbe) disable() {
	if probe == nil {
		return
	}
	probe.mu.Lock()
	probe.guard, probe.instance, probe.runtimeID = nil, "", ""
	probe.mu.Unlock()
}

func (probe *communityDisclosureGuardProbe) snapshot() (relayCommunityAuthorityScope, relayCommunityAuthorityHead, string, string, bool) {
	var deniedScope relayCommunityAuthorityScope
	var deniedHead relayCommunityAuthorityHead
	if probe == nil {
		return deniedScope, deniedHead, "", "", false
	}
	probe.mu.Lock()
	defer probe.mu.Unlock()
	if probe.guard == nil || probe.live == nil || !probe.live() {
		return deniedScope, deniedHead, "", "", false
	}
	guard := probe.guard
	// The Host may hold its operation lock while issuing this challenge.
	// A mutation holds guard.mu through Host PREPARE/FINALIZE; waiting here
	// would invert those locks. A busy guard is unavailable, never "clean".
	if !guard.mu.TryLock() {
		return deniedScope, deniedHead, "", "", false
	}
	defer guard.mu.Unlock()
	if guard.dirty || !guard.expected.valid() || !validHexID(probe.instance, 64) || !validHexID(probe.runtimeID, 32) {
		return deniedScope, deniedHead, "", "", false
	}
	return guard.scope, guard.expected, probe.runtimeID, probe.instance, true
}
