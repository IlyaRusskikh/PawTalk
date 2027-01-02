//go:build windows

package main

import "strconv"

// The stopped Host transition pins a bounded F7 budget independently of the
// Server volume. A live lease specializes it to the verified exact audience.
// This does not allocate queue space or authorize a device.
type windowsFriendDecisionF7BudgetPolicy struct {
	MaxAudienceCount        int   `json:"maxAudienceCount"`
	MaxEventsPerCapability  int64 `json:"maxEventsPerCapability"`
	MaxEnvelopeBytes        int64 `json:"maxEnvelopeBytes"`
	MaxCapabilityLifetimeMS int64 `json:"maxCapabilityLifetimeMs"`
}

func (p windowsFriendDecisionF7BudgetPolicy) valid() bool {
	return p.MaxAudienceCount >= 1 && p.MaxAudienceCount <= 17 &&
		p.MaxEventsPerCapability >= 16 && p.MaxEventsPerCapability <= 64 &&
		p.MaxEnvelopeBytes >= 3072 && p.MaxEnvelopeBytes <= 65536 &&
		p.MaxCapabilityLifetimeMS >= 1 && p.MaxCapabilityLifetimeMS <= 900000 &&
		int64(3+2*p.MaxAudienceCount)*p.MaxEnvelopeBytes*p.MaxEventsPerCapability <= 1<<30
}

func (p windowsFriendDecisionF7BudgetPolicy) fields() []string {
	return []string{strconv.Itoa(p.MaxAudienceCount),
		strconv.FormatInt(p.MaxEventsPerCapability, 10),
		strconv.FormatInt(p.MaxEnvelopeBytes, 10),
		strconv.FormatInt(p.MaxCapabilityLifetimeMS, 10)}
}

func (p windowsFriendDecisionF7BudgetPolicy) forAudience(count int) (windowsFriendDecisionLeaseBudget, bool) {
	if !p.valid() || count < 1 || count > p.MaxAudienceCount {
		return windowsFriendDecisionLeaseBudget{}, false
	}
	capabilities := int64(3 + 2*count)
	budget := windowsFriendDecisionLeaseBudget{AudienceCount: count,
		MaxCapabilitiesPerRequest: capabilities,
		MaxEventsPerCapability:    p.MaxEventsPerCapability,
		MaxEnvelopeBytes:          p.MaxEnvelopeBytes,
		MaxReservedBytes:          capabilities * p.MaxEnvelopeBytes * p.MaxEventsPerCapability,
		MaxCapabilityLifetimeMS:   p.MaxCapabilityLifetimeMS}
	return budget, budget.valid()
}

// Chosen only by the explicitly authorized stopped migration. Replacing this
// policy later requires another reviewed Host protocol transition.
func windowsFriendDecisionF7MigrationBudget() windowsFriendDecisionF7BudgetPolicy {
	return windowsFriendDecisionF7BudgetPolicy{MaxAudienceCount: 17,
		MaxEventsPerCapability: 16, MaxEnvelopeBytes: 8192,
		MaxCapabilityLifetimeMS: 900000}
}
