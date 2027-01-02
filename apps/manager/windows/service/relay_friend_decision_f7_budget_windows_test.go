//go:build windows

package main

import "testing"

func TestWindowsF7HostMigrationBudgetSpecializesExactAudience(t *testing.T) {
	policy := windowsFriendDecisionF7MigrationBudget()
	if !policy.valid() {
		t.Fatal("stopped Host policy invalid")
	}
	for _, count := range []int{1, 2, 17} {
		budget, ok := policy.forAudience(count)
		if !ok || budget.AudienceCount != count ||
			budget.MaxCapabilitiesPerRequest != int64(3+2*count) ||
			budget.MaxReservedBytes != budget.MaxCapabilitiesPerRequest*budget.MaxEnvelopeBytes*budget.MaxEventsPerCapability {
			t.Fatalf("audience %d changed Host budget: %+v", count, budget)
		}
	}
	for _, count := range []int{0, 18} {
		if _, ok := policy.forAudience(count); ok {
			t.Fatalf("audience %d exceeded Host policy", count)
		}
	}
	changed := policy
	changed.MaxAudienceCount = 18
	if changed.valid() {
		t.Fatal("unbounded historical audience accepted")
	}
	changed = policy
	changed.MaxEnvelopeBytes = 65537
	if changed.valid() {
		t.Fatal("unbounded event envelope accepted")
	}
	changed = policy
	changed.MaxEventsPerCapability = 0
	if changed.valid() {
		t.Fatal("missing event budget accepted")
	}
}
